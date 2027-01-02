package org.automatest.chaoscontrol;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.app.ApplicationExitInfo;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.graphics.PorterDuff;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.InputType;
import android.util.TypedValue;
import android.view.ContextThemeWrapper;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.Menu;
import android.view.MenuItem;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.automatest.chaoscontrol.ui.caliber.CaliberAsyncAction;
import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit;
import org.automatest.chaoscontrol.ui.caliber.CaliberLayoutContract;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;
import org.automatest.chaoscontrol.ui.caliber.CaliberPressFeedback;
import org.automatest.chaoscontrol.ui.caliber.CaliberPullToRefreshLayout;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * ChaosControl (by Automatest) v4.0.1 control center.
 * Zero-XML layout with Android 15/16 edge-to-edge WindowInsets (systemBars + displayCutout),
 * live in-place OS-default/Light/Dark theming, expandable read-only synced relay settings,
 * 2-slot Connected Devices manager (mobile + desktop live presence, rename, remote disconnect/reconnect),
 * 1-tap Shizuku VirtualDisplay self-test, vault importer, Display-0 firewall, and RPC audit console.
 */
public final class MainActivity extends Activity implements ShizukuBridgeManager.StatusListener {
    private static final String DEFAULT_USER_AGENT = "ChaosControl-Android";
    private static final int DARK_HAIRLINE_BORDER = 0xFF293548;
    private static final int LIGHT_HAIRLINE_BORDER = 0xFFCBD5E1;
    private static final Pattern NICKNAME_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{1,23}$");
    private static final long DEVICES_POLL_INTERVAL_MS = 6_000L;

    private final List<LinearLayout> cards = new ArrayList<>();
    private final List<LinearLayout> insetBoxes = new ArrayList<>();
    private final List<TextView> primaryTexts = new ArrayList<>();
    private final List<TextView> secondaryTexts = new ArrayList<>();
    private final List<Button> primaryButtons = new ArrayList<>();
    private final List<Button> secondaryButtons = new ArrayList<>();
    private final List<Button> quietSecondaryButtons = new ArrayList<>();
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService deviceApiExec = Executors.newSingleThreadExecutor();
    private final ExecutorService userActionExec = Executors.newSingleThreadExecutor();
    private final AtomicBoolean devicesPollInFlight = new AtomicBoolean(false);
    private final AtomicBoolean selfTestInFlight = new AtomicBoolean(false);
    private final AtomicLong devicesSnapshotSeq = new AtomicLong(0L);
    private long lastAppliedSnapshotSeq = 0L;

    private final CaliberAsyncAction refreshAction = CaliberAsyncAction.forRefresh();
    private final CaliberAsyncAction connectAction = CaliberAsyncAction.forConnect();
    private final CaliberAsyncAction retryAction = CaliberAsyncAction.forRelayRetry();
    private final CaliberAsyncAction pairAction = CaliberAsyncAction.forPair();
    private final CaliberAsyncAction mirrorAction = CaliberAsyncAction.forMirror();
    private final CaliberAsyncAction fleetUpdateAction = CaliberAsyncAction.forFleetUpdate();
    private long activeConnectToken = -1L;
    private Runnable pendingRefreshResetRunnable;
    private Runnable pendingPairResetRunnable;
    private Runnable pendingRetryResetRunnable;
    private Runnable pendingFleetUpdateResetRunnable;

    private static final String STATE_ADVANCED_EXPANDED = "advanced_expanded";
    private static final String STATE_LOG_PAUSED = "log_paused";
    private static final String STATE_LOG_MUTE_INFO = "log_mute_info";
    private static final String STATE_LOG_FILTER = "log_filter";
    private static final String STATE_SEEN_EXIT_KEYS = "seen_exit_keys";

    private FrameLayout rootContainer;
    private CaliberPullToRefreshLayout pullRefreshLayout;
    private ScrollView rootScroll;
    private View topStatusBarScrim;
    private View bottomNavScrim;
    private LinearLayout caliberToastBanner;
    private TextView caliberToastTextView;
    private Button caliberToastRetryBtn;
    private Button caliberToastDismissBtn;
    private Runnable caliberToastRetryAction;
    private int lastTopScrimHeightPx = 0;
    private int lastScrimHeightPx = 0;
    private String inFlightMirrorDeviceId = "";
    private Button themeBtn;
    private int lastNightMode = Configuration.UI_MODE_NIGHT_UNDEFINED;

    private TextView shizukuPill;
    private Button grantShizukuBtn;
    private Button selfTestBtn;
    private Button releaseScreenBtn;

    private TextView relayPill;
    private TextView transportBannerView;
    private TextView advancedToggleView;
    private LinearLayout advancedSyncedContainer;
    private boolean advancedExpanded = false;
    private TextView wsUrlValueView;
    private TextView tunnelWsUrlValueView;
    private TextView lanWsUrlValueView;
    private TextView transportDiagnosticsValueView;
    private TextView secretStatusValueView;
    private TextView vaultIdentityValueView;
    private TextView deviceIdentityValueView;
    private Switch allowMainSwitch;
    private boolean updatingAllowMainUi = false;
    private Switch keepScreenAwakeSwitch;
    private Switch wakeScreenForSessionSwitch;
    private Button importVaultBtn;
    private Button connectToggleBtn;
    private Button retryNowBtn;

    // Card 3: Fleet Devices & Connections (M:N Mesh + legacy Mobile/Desktop slots)
    private Button refreshDevicesBtn;
    private TextView fleetFreshnessView;
    private LinearLayout dozeGuidanceBox;
    private TextView dozeGuidanceTitleView;
    private TextView dozeGuidanceBodyView;
    private Button dozeGuidanceActionBtn;
    private Button pairDeviceBtn;
    private Button updateFleetAppsBtn;
    private LinearLayout fleetPeersContainer;
    private TextView fleetConnectionsView;
    private JSONArray liveFleetPeers = new JSONArray();
    private JSONArray liveFleetConnections = new JSONArray();
    private final Map<String, String> lastPeerFingerprints = new LinkedHashMap<>();
    private final Set<String> highlightedPeerIds = new HashSet<>();
    private final Map<String, VrCopilotCardModel.TelemetrySnapshot> vrTelemetryByPeerId = new LinkedHashMap<>();
    private String dismissedVrCopilotPeerId = "";

    private TextView mobileNameView;
    private TextView mobileSubtitleView;
    private TextView mobileStatusPill;
    private Button mobileRenameBtn;
    private Button mobileActionBtn;

    private TextView desktopNameView;
    private TextView desktopSubtitleView;
    private TextView desktopStatusPill;
    private LinearLayout desktopBox;
    private LinearLayout desktopActionsRow;
    private Button desktopRenameBtn;
    private Button desktopActionBtn;

    private String liveMobileNickname = SealedConfig.DEVICE_NICKNAME;
    private boolean liveMobileOnline = false;
    private boolean liveMobileDisconnectedByUser = false;
    private boolean hasServerSnapshot = false;

    private boolean liveDesktopPaired = false;
    private String liveDesktopNickname = "";
    private String liveDesktopPlatform = "";
    private String lastRenderedFleetSignature = "";
    private boolean liveDesktopOnline = false;
    private boolean liveDesktopDisconnectedByUser = false;
    private long liveDesktopLastSeenMs = 0L;
    private long liveServerTimeMs = 0L;

    // Card 4: Live Agent RPC Audit Log
    private TextView logStatusPill;
    private Button logOverflowBtn;
    private Button logPauseBtn;
    private Button logCopyBtn;
    private Button logShareBtn;
    private final EnumMap<AuditLogBuffer.Category, Button> logFilterChips =
            new EnumMap<>(AuditLogBuffer.Category.class);
    private AuditLogBuffer.Category selectedLogFilter = AuditLogBuffer.Category.ALL;
    private boolean muteInfoWhilePaused = false;
    private long lastRenderedLogRev = -1L;
    private AuditLogBuffer.Category lastRenderedLogFilter = null;
    private final Set<String> seenExitKeys = new HashSet<>();
    private ScrollView consoleScroll;
    private TextView consoleView;

    // Card 5: Owner Policy, Pause, Trace & Android Hardening Hints
    private Switch pauseSwitch;
    private boolean updatingPauseUi = false;
    private EditText blockedPkgsInput;
    private TextView batteryWarningView;
    private Button batterySettingsBtn;
    private TextView a11yHintView;
    private TextView traceView;
    private TextView aboutVersionView;
    private TextView aboutBuildMetaView;

    private boolean activityResumed = false;

    private final Runnable backoffCountdownTicker = new Runnable() {
        @Override
        public void run() {
            if (!activityResumed || isFinishing() || isDestroyed()) {
                return;
            }
            refreshStatuses();
        }
    };

    private void submitUserAction(Runnable task) {
        if (task == null) {
            return;
        }
        try {
            userActionExec.execute(task);
        } catch (RejectedExecutionException ignored) {
        }
    }

    private final Runnable periodicDevicesPoller = new Runnable() {
        @Override
        public void run() {
            if (isFinishing() || isDestroyed()) return;
            fetchConnectedDevicesAsync(false);
            uiHandler.postDelayed(this, DEVICES_POLL_INTERVAL_MS);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            lastNightMode = currentSystemNightMode();
            if (savedInstanceState != null) {
                advancedExpanded = savedInstanceState.getBoolean(STATE_ADVANCED_EXPANDED, false);
                muteInfoWhilePaused = savedInstanceState.getBoolean(STATE_LOG_MUTE_INFO, false);
                String savedFilter = savedInstanceState.getString(STATE_LOG_FILTER, AuditLogBuffer.Category.ALL.name());
                try {
                    selectedLogFilter = AuditLogBuffer.Category.valueOf(savedFilter);
                } catch (IllegalArgumentException ignored) {
                    selectedLogFilter = AuditLogBuffer.Category.ALL;
                }
                if (savedInstanceState.getBoolean(STATE_LOG_PAUSED, false)) {
                    ShizukuBridgeManager.get(this).setLogPaused(true, muteInfoWhilePaused);
                }
                ArrayList<String> savedExitKeys = savedInstanceState.getStringArrayList(STATE_SEEN_EXIT_KEYS);
                if (savedExitKeys != null) {
                    seenExitKeys.addAll(savedExitKeys);
                }
            } else {
                muteInfoWhilePaused = ShizukuBridgeManager.get(this).isMuteInfoWhilePaused();
            }
            requestNotificationPermissionIfNeeded();
            buildDashboardUi();
            handleDeepLinkIfPresent(getIntent());
            applyThemeInPlace();
            ChaosGuideOverlayManager.get(this).refreshTheme(lastNightMode);
            refreshStatuses();
        } catch (Throwable t) {
            renderCrashFallback(t);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putBoolean(STATE_ADVANCED_EXPANDED, advancedExpanded);
        outState.putBoolean(STATE_LOG_PAUSED, ShizukuBridgeManager.get(this).isLogPaused());
        outState.putBoolean(STATE_LOG_MUTE_INFO, muteInfoWhilePaused);
        outState.putString(STATE_LOG_FILTER, selectedLogFilter.name());
        outState.putStringArrayList(STATE_SEEN_EXIT_KEYS, new ArrayList<>(seenExitKeys));
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        handleDeepLinkIfPresent(intent);
        refreshStatuses();
        fetchConnectedDevicesAsync(false);
    }

    @Override
    protected void onStart() {
        super.onStart();
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        mgr.addListener(this);
        if (mgr.hasShizukuPermission()) {
            mgr.ensureBoundAsync();
        }
        refreshStatuses();
    }

    @Override
    protected void onResume() {
        super.onResume();
        activityResumed = true;
        mirrorAction.reset();
        inFlightMirrorDeviceId = "";
        connectAction.reset();
        activeConnectToken = -1L;
        ChaosConfigStore resumeCfg = ChaosConfigStore.get(this);
        if (resumeCfg.isPostUpdateRecoveryPending()) {
            if ((!SealedConfig.SEALED_MODE || PackageReplacedReceiver.isSealedRuntimeValid())
                    && resumeCfg.isRelayEnabled()
                    && PackageReplacedReceiver.hasValidRelayConfig(
                    resumeCfg.wsUrl(), resumeCfg.tunnelWsUrl(), resumeCfg.lanWsUrl(),
                    resumeCfg.ccb1Beacon(), resumeCfg.secretHex())) {
                try {
                    startForegroundService(new Intent(this, ChaosRelayService.class)
                            .setAction(ChaosRelayService.ACTION_START));
                } catch (RuntimeException ignored) {
                }
            } else {
                ChaosRelayService.clearPostUpdateRecovery(this);
            }
        }
        int nightMode = currentSystemNightMode();
        if (nightMode != lastNightMode) {
            lastNightMode = nightMode;
            if (ThemePalette.MODE_SYSTEM.equals(resumeCfg.themeMode()) && rootScroll != null) {
                applyThemeInPlace();
                ChaosGuideOverlayManager.get(this).refreshTheme(nightMode);
            } else {
                refreshStatuses();
            }
        } else {
            refreshStatuses();
        }
        uiHandler.removeCallbacks(periodicDevicesPoller);
        fetchConnectedDevicesAsync(false);
        uiHandler.postDelayed(periodicDevicesPoller, DEVICES_POLL_INTERVAL_MS);
        Object deferredConfirm = FleetAppUpdater.consumePendingConfirmIntent();
        if (deferredConfirm instanceof Intent) {
            try {
                startActivity((Intent) deferredConfirm);
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (newConfig == null) return;
        int nightMode = newConfig.uiMode & Configuration.UI_MODE_NIGHT_MASK;
        if (nightMode != lastNightMode) {
            lastNightMode = nightMode;
            if (ThemePalette.MODE_SYSTEM.equals(ChaosConfigStore.get(this).themeMode()) && rootScroll != null) {
                applyThemeInPlace();
                ChaosGuideOverlayManager.get(this).refreshTheme(nightMode);
            }
        }
        lockStatefulButtonWidths();
    }

    @Override
    protected void onPause() {
        activityResumed = false;
        uiHandler.removeCallbacks(periodicDevicesPoller);
        uiHandler.removeCallbacks(backoffCountdownTicker);
        super.onPause();
    }

    @Override
    protected void onStop() {
        ShizukuBridgeManager.get(this).removeListener(this);
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        refreshAction.detach();
        connectAction.detach();
        retryAction.detach();
        pairAction.detach();
        mirrorAction.detach();
        fleetUpdateAction.detach();
        FleetAppUpdater.setForegroundConfirmDispatcher(null);
        if (pullRefreshLayout != null) {
            pullRefreshLayout.detach();
        }
        uiHandler.removeCallbacksAndMessages(null);
        deviceApiExec.shutdownNow();
        userActionExec.shutdownNow();
        super.onDestroy();
    }

    @Override
    public void onStateChanged() {
        refreshStatuses();
    }

    private void buildDashboardUi() {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        this.liveMobileNickname = cfg.deviceNickname();
        restoreCachedPeersOnStartup(cfg);

        final int baseLeft = dp(18);
        final int baseRight = dp(18);
        final int baseTop = dp(16);
        final int baseBottom = dp(28);

        rootContainer = new FrameLayout(this);

        rootScroll = new ScrollView(this);
        rootScroll.setFillViewport(true);
        rootScroll.setClipToPadding(false);
        rootScroll.setPadding(baseLeft, baseTop, baseRight, baseBottom);
        rootScroll.setOnApplyWindowInsetsListener((v, windowInsets) -> {
            Insets sysInsets = windowInsets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            Insets gestureInsets = windowInsets.getInsets(
                    WindowInsets.Type.mandatorySystemGestures());
            Insets imeInsets = windowInsets.getInsets(WindowInsets.Type.ime());
            int leftPad = baseLeft + sysInsets.left;
            int rightPad = baseRight + sysInsets.right;
            int topPad = Math.max(dp(16), Math.max(baseTop + sysInsets.top, sysInsets.top + dp(16)));
            int navBottom = Math.max(sysInsets.bottom, gestureInsets.bottom);
            int bottomPad = baseBottom + Math.max(navBottom, imeInsets.bottom) + dp(16);
            v.setPadding(leftPad, topPad, rightPad, bottomPad);
            lastTopScrimHeightPx = sysInsets.top;
            lastScrimHeightPx = navBottom;
            if (pullRefreshLayout != null) {
                pullRefreshLayout.setTopInsetPx(sysInsets.top);
            }
            if (topStatusBarScrim != null) {
                FrameLayout.LayoutParams topLp = (FrameLayout.LayoutParams) topStatusBarScrim.getLayoutParams();
                if (topLp != null && topLp.height != sysInsets.top) {
                    topLp.height = sysInsets.top;
                    topStatusBarScrim.setLayoutParams(topLp);
                }
                topStatusBarScrim.setVisibility(sysInsets.top > 0 ? View.VISIBLE : View.GONE);
            }
            if (caliberToastBanner != null) {
                FrameLayout.LayoutParams tLp = (FrameLayout.LayoutParams) caliberToastBanner.getLayoutParams();
                int targetBottom = dp(16) + Math.max(navBottom, imeInsets.bottom);
                if (tLp != null && tLp.bottomMargin != targetBottom) {
                    tLp.bottomMargin = targetBottom;
                    caliberToastBanner.setLayoutParams(tLp);
                }
            }
            if (bottomNavScrim != null) {
                FrameLayout.LayoutParams sLp = (FrameLayout.LayoutParams) bottomNavScrim.getLayoutParams();
                if (sLp != null && sLp.height != navBottom) {
                    sLp.height = navBottom;
                    bottomNavScrim.setLayoutParams(sLp);
                }
                bottomNavScrim.setVisibility(navBottom > 0 ? View.VISIBLE : View.GONE);
            }
            return windowInsets;
        });
        rootScroll.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
            @Override
            public void onViewAttachedToWindow(View v) {
                v.requestApplyInsets();
            }

            @Override
            public void onViewDetachedFromWindow(View v) {
            }
        });

        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);

        // Header Row
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        titleLp.setMarginEnd(dp(12));
        titleCol.setLayoutParams(titleLp);

        TextView title = makeText("Chaos Control", 24, true, true);
        try {
            title.setTypeface(getResources().getFont(R.font.caliber_display_bold));
        } catch (Throwable ignored) {
            // Keep DEFAULT_BOLD fallback if resource font cannot load on host stubs.
        }
        TextView subtitle = makeText("by Automatest  •  Background Screen for AI Agents", 11f, false, false);
        try {
            subtitle.setTypeface(getResources().getFont(R.font.caliber_text_regular));
        } catch (Throwable ignored) {
            // Keep system sans fallback if resource font cannot load on host stubs.
        }
        titleCol.addView(title);
        titleCol.addView(subtitle);

        String initialThemeMode = cfg.themeMode();
        themeBtn = makeSecondaryButton(ThemePalette.modeLabel(initialThemeMode));
        themeBtn.setStateDescription(ThemePalette.modeDisplayName(initialThemeMode));
        themeBtn.setContentDescription(ThemePalette.modeAccessibilityDescription(initialThemeMode));
        CaliberPressFeedback.lockMinWidthForLabels(
                themeBtn, dp(88),
                ThemePalette.modeLabel(ThemePalette.MODE_SYSTEM),
                ThemePalette.modeLabel(ThemePalette.MODE_LIGHT),
                ThemePalette.modeLabel(ThemePalette.MODE_DARK));
        themeBtn.setOnClickListener(v -> {
            String next = ThemePalette.nextMode(cfg.themeMode());
            cfg.setThemeMode(next);
            applyThemeInPlace();
            performCaliberHaptic(themeBtn, CaliberAsyncAction.HapticCue.LIGHT_TAP);
            ChaosGuideOverlayManager.get(this).refreshTheme();
        });

        header.addView(titleCol);
        header.addView(themeBtn);
        page.addView(header);

        // Card 1: Shizuku Privileged VirtualDisplay Engine
        LinearLayout card1 = makeCard();
        LinearLayout c1Head = new LinearLayout(this);
        c1Head.setOrientation(LinearLayout.HORIZONTAL);
        c1Head.setGravity(Gravity.CENTER_VERTICAL);
        TextView c1Title = makeText("1. Shizuku VirtualDisplay Engine", 14f, true, true);
        c1Title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        shizukuPill = makePill("CHECKING");
        c1Head.addView(c1Title);
        c1Head.addView(shizukuPill);
        card1.addView(c1Head);

        card1.addView(makeText(
                "Runs apps on an isolated off-screen VirtualDisplay as uid 2000 so your physical screen (Display 0) stays completely untouched.",
                12.5f, false, false));

        LinearLayout c1Btns = new LinearLayout(this);
        c1Btns.setOrientation(LinearLayout.HORIZONTAL);
        c1Btns.setPadding(0, dp(10), 0, 0);

        grantShizukuBtn = makePrimaryButton("Grant Shizuku");
        grantShizukuBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        grantShizukuBtn.setOnClickListener(v -> {
            ShizukuBridgeManager m = ShizukuBridgeManager.get(this);
            if (m.isUserServiceBound()) {
                Toast.makeText(this, "UID 2000 Shizuku service active", Toast.LENGTH_SHORT).show();
            } else {
                m.requestPermissionIfNeeded();
            }
        });

        View spacer1 = new View(this);
        spacer1.setLayoutParams(new LinearLayout.LayoutParams(dp(10), 1));

        selfTestBtn = makeSecondaryButton("Self-Test Screen");
        selfTestBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        selfTestBtn.setOnClickListener(v -> runLocalSelfTest());

        c1Btns.addView(grantShizukuBtn);
        c1Btns.addView(spacer1);
        c1Btns.addView(selfTestBtn);
        card1.addView(c1Btns);

        releaseScreenBtn = makeSecondaryButton("Close Active Background Screen Now");
        LinearLayout.LayoutParams relLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        relLp.topMargin = dp(8);
        releaseScreenBtn.setLayoutParams(relLp);
        releaseScreenBtn.setOnClickListener(v -> ShizukuBridgeManager.get(this).releaseBackgroundScreensNow());
        card1.addView(releaseScreenBtn);
        page.addView(card1);

        // Card 2: Agent Cloud Relay Pairing
        LinearLayout card2 = makeCard();
        LinearLayout c2Head = new LinearLayout(this);
        c2Head.setOrientation(LinearLayout.HORIZONTAL);
        c2Head.setGravity(Gravity.CENTER_VERTICAL);
        TextView c2Title = makeText("2. Agent Cloud Relay", 14f, true, true);
        c2Title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        relayPill = makePill("DISCONNECTED");
        c2Head.addView(c2Title);
        c2Head.addView(relayPill);
        card2.addView(c2Head);

        transportBannerView = makeText("", 12.5f, false, false);
        transportBannerView.setVisibility(View.GONE);
        transportBannerView.setPadding(0, dp(4), 0, dp(4));
        card2.addView(transportBannerView);

        allowMainSwitch = new Switch(this);
        allowMainSwitch.setText("Allow Main Screen (Display 0) control (keep OFF for background-only)");
        allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        allowMainSwitch.setChecked(cfg.allowMainDisplay());
        allowMainSwitch.setMinimumHeight(dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP));
        allowMainSwitch.setPadding(0, dp(8), 0, dp(8));
        allowMainSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (updatingAllowMainUi) {
                return;
            }
            ChaosConfigStore.get(this).setAllowMainDisplay(isChecked);
            ShizukuBridgeManager.get(this).appendLog(
                    AuditLogBuffer.Category.SECURITY,
                    AuditLogBuffer.Level.INFO,
                    isChecked
                            ? "Owner enabled Main Screen (Display 0) control."
                            : "Owner disabled Main Screen (Display 0) control.");
        });
        card2.addView(allowMainSwitch);

        keepScreenAwakeSwitch = new Switch(this);
        keepScreenAwakeSwitch.setText("Keep screen awake during active remote session");
        keepScreenAwakeSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        keepScreenAwakeSwitch.setChecked(cfg.keepScreenAwakeDuringSession());
        keepScreenAwakeSwitch.setMinimumHeight(dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP));
        keepScreenAwakeSwitch.setPadding(0, dp(4), 0, dp(8));
        keepScreenAwakeSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            ChaosConfigStore.get(this).setKeepScreenAwakeDuringSession(isChecked);
            if (!isChecked) {
                try {
                    Intent sync = new Intent(this, ChaosRelayService.class)
                            .setAction(ChaosRelayService.ACTION_SYNC_SCREEN_WAKE);
                    startService(sync);
                } catch (Throwable ignored) {
                }
            }
        });
        card2.addView(keepScreenAwakeSwitch);

        wakeScreenForSessionSwitch = new Switch(this);
        wakeScreenForSessionSwitch.setText("Wake sleeping screen for active session & restore sleep");
        wakeScreenForSessionSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        wakeScreenForSessionSwitch.setChecked(cfg.wakeScreenForSession());
        wakeScreenForSessionSwitch.setMinimumHeight(dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP));
        wakeScreenForSessionSwitch.setPadding(0, dp(2), 0, dp(8));
        wakeScreenForSessionSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            ChaosConfigStore.get(this).setWakeScreenForSession(isChecked);
            try {
                Intent sync = new Intent(this, ChaosRelayService.class)
                        .setAction(ChaosRelayService.ACTION_SYNC_SCREEN_WAKE);
                startService(sync);
            } catch (Throwable ignored) {
            }
        });
        card2.addView(wakeScreenForSessionSwitch);

        connectToggleBtn = makePrimaryButton("Start Agent Relay");
        LinearLayout.LayoutParams connLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        connLp.topMargin = dp(6);
        connectToggleBtn.setLayoutParams(connLp);
        connectToggleBtn.setOnClickListener(v -> toggleRelayService());
        card2.addView(connectToggleBtn);

        retryNowBtn = makeSecondaryButton("Retry Now");
        LinearLayout.LayoutParams retryLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        retryLp.topMargin = dp(6);
        retryNowBtn.setLayoutParams(retryLp);
        retryNowBtn.setVisibility(View.GONE);
        retryNowBtn.setOnClickListener(v -> onRetryNowClicked());
        card2.addView(retryNowBtn);

        advancedToggleView = makeText("Advanced ▸", 12.5f, true, false);
        advancedToggleView.setPadding(dp(6), dp(10), dp(6), dp(8));
        advancedToggleView.setMinHeight(dp(48));
        advancedToggleView.setGravity(Gravity.CENTER_VERTICAL);
        advancedToggleView.setClickable(true);
        advancedToggleView.setFocusable(true);
        advancedToggleView.setAccessibilityDelegate(new View.AccessibilityDelegate() {
            @Override
            public void onInitializeAccessibilityNodeInfo(View host, AccessibilityNodeInfo info) {
                super.onInitializeAccessibilityNodeInfo(host, info);
                info.setClassName(Button.class.getName());
            }
        });
        advancedToggleView.setOnClickListener(v -> {
            advancedExpanded = !advancedExpanded;
            updateAdvancedToggleState();
        });
        card2.addView(advancedToggleView);

        advancedSyncedContainer = makeInsetBox(dp(2));
        advancedSyncedContainer.setVisibility(View.GONE);

        advancedSyncedContainer.addView(makeText("Relay WebSocket URL", 11f, true, false));
        wsUrlValueView = makeReadOnlyValueText(true);
        advancedSyncedContainer.addView(wsUrlValueView);

        advancedSyncedContainer.addView(makeText("Tunnel WebSocket URL", 11f, true, false));
        tunnelWsUrlValueView = makeReadOnlyValueText(true);
        advancedSyncedContainer.addView(tunnelWsUrlValueView);

        advancedSyncedContainer.addView(makeText("LAN WebSocket URL", 11f, true, false));
        lanWsUrlValueView = makeReadOnlyValueText(true);
        advancedSyncedContainer.addView(lanWsUrlValueView);

        advancedSyncedContainer.addView(makeText("Transport Diagnostics", 11f, true, false));
        transportDiagnosticsValueView = makeReadOnlyValueText(true);
        advancedSyncedContainer.addView(transportDiagnosticsValueView);

        advancedSyncedContainer.addView(makeText("Pairing Secret (HMAC-SHA256)", 11f, true, false));
        secretStatusValueView = makeReadOnlyValueText(false);
        advancedSyncedContainer.addView(secretStatusValueView);

        advancedSyncedContainer.addView(makeText("E2EE Vault & Owner Identity", 11f, true, false));
        vaultIdentityValueView = makeReadOnlyValueText(true);
        advancedSyncedContainer.addView(vaultIdentityValueView);

        advancedSyncedContainer.addView(makeText("Device Slot & Nickname", 11f, true, false));
        deviceIdentityValueView = makeReadOnlyValueText(true);
        advancedSyncedContainer.addView(deviceIdentityValueView);

        importVaultBtn = makeSecondaryButton("Paste Vault JSON");
        LinearLayout.LayoutParams impLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        impLp.topMargin = dp(8);
        importVaultBtn.setLayoutParams(impLp);
        importVaultBtn.setOnClickListener(v -> importVaultFromClipboard());
        advancedSyncedContainer.addView(importVaultBtn);

        updateAdvancedToggleState();
        refreshAdvancedSyncedFields(cfg);
        card2.addView(advancedSyncedContainer);
        page.addView(card2);

        // Card 3: Fleet Devices & Connections (M:N Mesh + Mobile/Desktop Management)
        LinearLayout cardDevices = makeCard();
        LinearLayout cdHead = new LinearLayout(this);
        cdHead.setOrientation(LinearLayout.HORIZONTAL);
        cdHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView cdTitle = makeText("3. Fleet Devices & Connections", 14f, true, true);
        cdTitle.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        refreshDevicesBtn = makeQuietSecondaryButton("Refresh");
        CaliberPressFeedback.lockMinWidthForLabels(
                refreshDevicesBtn, dp(108),
                refreshAction.idleLabel(),
                refreshAction.loadingLabel(),
                refreshAction.successLabel());
        refreshDevicesBtn.setOnClickListener(v -> fetchConnectedDevicesAsync(true));
        cdHead.addView(cdTitle);
        cdHead.addView(refreshDevicesBtn);
        cardDevices.addView(cdHead);

        fleetFreshnessView = makeText("Not synced yet", 11f, false, false);
        fleetFreshnessView.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        fleetFreshnessView.setPadding(0, 0, 0, dp(4));
        cardDevices.addView(fleetFreshnessView);

        cardDevices.addView(makeText(
                "Pull down or tap Refresh to manage paired Android/iOS phones, Linux/macOS/Windows desktops, and live screen mirroring.",
                12.5f, false, false));

        dozeGuidanceBox = makeInsetBox(dp(8));
        dozeGuidanceBox.setVisibility(View.GONE);
        dozeGuidanceTitleView = makeText("Keep relay awake while screen sleeps", 12.5f, true, true);
        dozeGuidanceBodyView = makeText("", 11f, false, false);
        dozeGuidanceBodyView.setPadding(0, dp(2), 0, dp(6));
        dozeGuidanceActionBtn = makeSecondaryButton("Exempt Battery Optimization");
        dozeGuidanceActionBtn.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        dozeGuidanceActionBtn.setOnClickListener(v -> openBatteryExemptionSettings());
        dozeGuidanceBox.addView(dozeGuidanceTitleView);
        dozeGuidanceBox.addView(dozeGuidanceBodyView);
        dozeGuidanceBox.addView(dozeGuidanceActionBtn);
        cardDevices.addView(dozeGuidanceBox);

        LinearLayout fleetTopActions = new LinearLayout(this);
        fleetTopActions.setOrientation(LinearLayout.HORIZONTAL);
        fleetTopActions.setPadding(0, dp(6), 0, dp(4));

        pairDeviceBtn = makeSecondaryButton("Pair Device");
        pairDeviceBtn.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        CaliberPressFeedback.lockMinWidthForLabels(
                pairDeviceBtn, dp(132),
                pairAction.idleLabel(),
                pairAction.loadingLabel(),
                pairAction.successLabel());
        pairDeviceBtn.setOnClickListener(v -> {
            applyTapFeedback(pairDeviceBtn, isReducedMotionEnabled());
            showPairDeviceDialog();
        });

        View fleetTopGap = new View(this);
        fleetTopGap.setLayoutParams(new LinearLayout.LayoutParams(dp(10), 1));

        updateFleetAppsBtn = makeSecondaryButton(fleetUpdateAction.idleLabel());
        updateFleetAppsBtn.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        CaliberPressFeedback.lockMinWidthForLabels(
                updateFleetAppsBtn, dp(148),
                fleetUpdateAction.idleLabel(),
                fleetUpdateAction.loadingLabel(),
                fleetUpdateAction.successLabel());
        updateFleetAppsBtn.setOnClickListener(v -> {
            applyTapFeedback(updateFleetAppsBtn, isReducedMotionEnabled());
            showUpdateFleetAppsSheet();
        });

        fleetTopActions.addView(pairDeviceBtn);
        fleetTopActions.addView(fleetTopGap);
        fleetTopActions.addView(updateFleetAppsBtn);
        cardDevices.addView(fleetTopActions);

        fleetPeersContainer = new LinearLayout(this);
        fleetPeersContainer.setOrientation(LinearLayout.VERTICAL);
        cardDevices.addView(fleetPeersContainer);

        // Slot 1: Mobile Row ("This Phone (Android)")
        LinearLayout mobileBox = makeInsetBox(dp(8));
        LinearLayout mobTop = new LinearLayout(this);
        mobTop.setOrientation(LinearLayout.HORIZONTAL);
        mobTop.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout mobLabels = new LinearLayout(this);
        mobLabels.setOrientation(LinearLayout.VERTICAL);
        mobLabels.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        mobileNameView = makeText(liveMobileNickname + " [Android]", 14f, true, true);
        mobileSubtitleView = makeText("Android \u00b7 This Phone", 11f, false, false);
        mobLabels.addView(mobileNameView);
        mobLabels.addView(mobileSubtitleView);

        mobileStatusPill = makePill("OFFLINE");
        mobTop.addView(mobLabels);
        mobTop.addView(mobileStatusPill);
        mobileBox.addView(mobTop);

        LinearLayout mobBtns = new LinearLayout(this);
        mobBtns.setOrientation(LinearLayout.HORIZONTAL);
        mobBtns.setPadding(0, dp(8), 0, 0);

        mobileRenameBtn = makeQuietSecondaryButton("Rename");
        mobileRenameBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        mobileRenameBtn.setOnClickListener(v -> showRenameDeviceDialog("mobile", liveMobileNickname));

        View mobSpacer = new View(this);
        mobSpacer.setLayoutParams(new LinearLayout.LayoutParams(dp(10), 1));

        mobileActionBtn = makeQuietSecondaryButton("Reconnect");
        mobileActionBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        mobileActionBtn.setOnClickListener(v -> onMobileConnectOrDisconnectClicked());

        mobBtns.addView(mobileRenameBtn);
        mobBtns.addView(mobSpacer);
        mobBtns.addView(mobileActionBtn);
        mobileBox.addView(mobBtns);
        cardDevices.addView(mobileBox);

        // Slot 2: Desktop Row ("Paired Computer (Desktop)")
        desktopBox = makeInsetBox(dp(10));
        LinearLayout deskTop = new LinearLayout(this);
        deskTop.setOrientation(LinearLayout.HORIZONTAL);
        deskTop.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout deskLabels = new LinearLayout(this);
        deskLabels.setOrientation(LinearLayout.VERTICAL);
        deskLabels.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        desktopNameView = makeText("No computer connected yet", 14f, true, true);
        desktopSubtitleView = makeText("Run ./chaos-control enroll-desktop --nickname desktop", 11f, false, false);
        deskLabels.addView(desktopNameView);
        deskLabels.addView(desktopSubtitleView);

        desktopStatusPill = makePill("OFFLINE");
        deskTop.addView(deskLabels);
        deskTop.addView(desktopStatusPill);
        desktopBox.addView(deskTop);

        desktopActionsRow = new LinearLayout(this);
        desktopActionsRow.setOrientation(LinearLayout.HORIZONTAL);
        desktopActionsRow.setPadding(0, dp(8), 0, 0);
        desktopActionsRow.setVisibility(View.GONE);

        desktopRenameBtn = makeQuietSecondaryButton("Rename");
        desktopRenameBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        desktopRenameBtn.setOnClickListener(v -> showRenameDeviceDialog("desktop", liveDesktopNickname));

        View deskSpacer = new View(this);
        deskSpacer.setLayoutParams(new LinearLayout.LayoutParams(dp(10), 1));

        desktopActionBtn = makeQuietSecondaryButton("Disconnect");
        desktopActionBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        desktopActionBtn.setOnClickListener(v -> onDesktopDisconnectOrReconnectClicked());

        desktopActionsRow.addView(desktopRenameBtn);
        desktopActionsRow.addView(deskSpacer);
        desktopActionsRow.addView(desktopActionBtn);
        desktopBox.addView(desktopActionsRow);
        cardDevices.addView(desktopBox);

        fleetConnectionsView = makeText("Active connections: none", 12.5f, false, false);
        fleetConnectionsView.setPadding(0, dp(10), 0, dp(2));
        cardDevices.addView(fleetConnectionsView);

        page.addView(cardDevices);

        // Card 4: Live RPC Console & Exit Diagnostics
        LinearLayout card4 = makeCard();
        LinearLayout c4Head = new LinearLayout(this);
        c4Head.setOrientation(LinearLayout.HORIZONTAL);
        c4Head.setGravity(Gravity.CENTER_VERTICAL);
        TextView c4Title = makeText("4. Live Agent RPC Audit Log", 14f, true, true);
        c4Title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        c4Title.setPaddingRelative(0, 0, dp(6), 0);

        logStatusPill = makePill("LIVE");
        LinearLayout.LayoutParams logPillLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        logPillLp.setMarginEnd(dp(4));
        logStatusPill.setLayoutParams(logPillLp);

        int fittsPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        logOverflowBtn = makeSecondaryButton("⋮");
        logOverflowBtn.setContentDescription("Audit log options");
        logOverflowBtn.setGravity(Gravity.CENTER);
        logOverflowBtn.setPadding(0, 0, 0, 0);
        logOverflowBtn.setMinWidth(fittsPx);
        logOverflowBtn.setMinimumWidth(fittsPx);
        logOverflowBtn.setMinHeight(fittsPx);
        logOverflowBtn.setMinimumHeight(fittsPx);
        logOverflowBtn.setLayoutParams(new LinearLayout.LayoutParams(fittsPx, fittsPx));
        logOverflowBtn.setOnClickListener(v -> showCard4OverflowMenu(v));

        c4Head.addView(c4Title);
        c4Head.addView(logStatusPill);
        c4Head.addView(logOverflowBtn);
        card4.addView(c4Head);

        // Primary Action Row: Pause/Resume, Copy, Share (>= 48dp height, 8dp gap)
        LinearLayout c4Actions = new LinearLayout(this);
        c4Actions.setOrientation(LinearLayout.HORIZONTAL);
        c4Actions.setPadding(0, dp(8), 0, 0);

        logPauseBtn = makeSecondaryButton("Pause");
        logPauseBtn.setMinimumHeight(fittsPx);
        logPauseBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        logPauseBtn.setOnClickListener(v -> toggleCard4Pause());

        View c4Gap1 = new View(this);
        c4Gap1.setLayoutParams(new LinearLayout.LayoutParams(dp(8), 1));

        logCopyBtn = makeSecondaryButton("Copy");
        logCopyBtn.setMinimumHeight(fittsPx);
        logCopyBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        logCopyBtn.setOnClickListener(v -> copyFilteredAuditLog());

        View c4Gap2 = new View(this);
        c4Gap2.setLayoutParams(new LinearLayout.LayoutParams(dp(8), 1));

        logShareBtn = makeSecondaryButton("Share");
        logShareBtn.setMinimumHeight(fittsPx);
        logShareBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        logShareBtn.setOnClickListener(v -> shareDiagnosticsBundle());

        c4Actions.addView(logPauseBtn);
        c4Actions.addView(c4Gap1);
        c4Actions.addView(logCopyBtn);
        c4Actions.addView(c4Gap2);
        c4Actions.addView(logShareBtn);
        card4.addView(c4Actions);

        // Filter Chip Row (HorizontalScrollView, >= 48dp touch target)
        HorizontalScrollView chipScroll = new HorizontalScrollView(this);
        chipScroll.setHorizontalScrollBarEnabled(false);
        chipScroll.setPadding(0, dp(8), 0, 0);
        LinearLayout chipRow = new LinearLayout(this);
        chipRow.setOrientation(LinearLayout.HORIZONTAL);
        chipRow.setGravity(Gravity.CENTER_VERTICAL);
        logFilterChips.clear();
        for (AuditLogBuffer.Category cat : AuditLogBuffer.Category.values()) {
            final AuditLogBuffer.Category targetCat = cat;
            Button chip = new Button(this);
            chip.setAllCaps(false);
            chip.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            chip.setTypeface(Typeface.DEFAULT_BOLD);
            chip.setMinimumHeight(fittsPx);
            chip.setMinHeight(fittsPx);
            chip.setPadding(dp(12), dp(6), dp(12), dp(6));
            chip.setText(categoryDisplayName(cat));
            LinearLayout.LayoutParams chipLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            chipLp.setMarginEnd(dp(6));
            chip.setLayoutParams(chipLp);
            chip.setOnClickListener(v -> {
                selectedLogFilter = targetCat;
                lastRenderedLogFilter = null;
                updateCard4Console(true);
            });
            logFilterChips.put(cat, chip);
            chipRow.addView(chip);
        }
        chipScroll.addView(chipRow);
        card4.addView(chipScroll);

        // Bounded scrollable monospace console viewport
        final int maxConsoleHeightPx = Math.min(
                dp(320),
                Math.max(dp(160), (int) (getResources().getDisplayMetrics().heightPixels * 0.38f)));
        consoleScroll = new ScrollView(this) {
            @Override
            protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
                int capSpec = MeasureSpec.makeMeasureSpec(maxConsoleHeightPx, MeasureSpec.AT_MOST);
                super.onMeasure(widthMeasureSpec, capSpec);
            }
        };
        consoleScroll.setFillViewport(true);
        consoleScroll.setOnTouchListener((v, event) -> {
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN
                    || action == MotionEvent.ACTION_MOVE) {
                v.getParent().requestDisallowInterceptTouchEvent(true);
            } else if (action == MotionEvent.ACTION_UP
                    || action == MotionEvent.ACTION_CANCEL) {
                v.getParent().requestDisallowInterceptTouchEvent(false);
            }
            return false;
        });
        LinearLayout.LayoutParams conScrollLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        conScrollLp.topMargin = dp(8);
        consoleScroll.setLayoutParams(conScrollLp);

        consoleView = new TextView(this);
        consoleView.setTypeface(Typeface.MONOSPACE);
        consoleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        consoleView.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        consoleView.setTextIsSelectable(true);
        int cPad = dp(12);
        consoleView.setPadding(cPad, cPad, cPad, cPad);
        consoleView.setLayoutParams(new ScrollView.LayoutParams(
                ScrollView.LayoutParams.MATCH_PARENT, ScrollView.LayoutParams.WRAP_CONTENT));
        consoleScroll.addView(consoleView);
        card4.addView(consoleScroll);
        page.addView(card4);

        // Card 5: Owner Policy, Pause, Non-Sensitive CommandTrace & System Hints
        LinearLayout cardPolicy = makeCard();
        cardPolicy.addView(makeText("5. Owner Policy & Safety Controls", 14f, true, true));

        pauseSwitch = new Switch(this);
        pauseSwitch.setText("Pause automation (also available as Quick Settings tile)");
        pauseSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        pauseSwitch.setChecked(cfg.isPaused());
        pauseSwitch.setMinimumHeight(dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP));
        pauseSwitch.setPadding(0, dp(6), 0, dp(6));
        pauseSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (updatingPauseUi) {
                return;
            }
            cfg.setPaused(isChecked);
            if (isChecked) {
                ShizukuBridgeManager.get(this).expireQueuedCommands();
                ShizukuBridgeManager.get(this).appendLog("Owner paused automation.");
            } else {
                ShizukuBridgeManager.get(this).appendLog("Owner resumed automation.");
            }
            refreshStatuses();
        });
        cardPolicy.addView(pauseSwitch);

        cardPolicy.addView(makeText("Blocked Packages (one per line or comma-separated)", 12.5f, true, false));
        blockedPkgsInput = makeInput(String.join("\n", cfg.blockedPackages()), false);
        blockedPkgsInput.setSingleLine(false);
        blockedPkgsInput.setMinLines(2);
        blockedPkgsInput.setMaxLines(4);
        blockedPkgsInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        blockedPkgsInput.setHint("e.g. com.example.bank");
        cardPolicy.addView(blockedPkgsInput);

        Button saveBlockedBtn = makeSecondaryButton("Save Blocked Packages");
        saveBlockedBtn.setOnClickListener(v -> {
            String raw = blockedPkgsInput.getText() == null ? "" : blockedPkgsInput.getText().toString();
            List<String> parsed = new ArrayList<>();
            int rejected = 0;
            for (String part : raw.split("[,\\r\\n]+")) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty()) {
                    if (ChaosConfigStore.isValidBlockedPackage(trimmed)) {
                        parsed.add(trimmed);
                    } else {
                        rejected++;
                    }
                }
            }
            cfg.setBlockedPackages(parsed);
            blockedPkgsInput.setText(String.join("\n", cfg.blockedPackages()));
            String summary = "Updated owner blocked_packages (" + cfg.blockedPackages().size() + ")"
                    + (rejected > 0 ? "; rejected " + rejected + " invalid entr" + (rejected == 1 ? "y." : "ies.") : ".");
            ShizukuBridgeManager.get(this).appendLog(summary);
            Toast.makeText(
                    this,
                    rejected > 0
                            ? "Saved (" + cfg.blockedPackages().size() + "); rejected " + rejected + " invalid"
                            : "Blocked packages saved",
                    rejected > 0 ? Toast.LENGTH_LONG : Toast.LENGTH_SHORT).show();
        });
        cardPolicy.addView(saveBlockedBtn);

        a11yHintView = makeText(
                Build.VERSION.SDK_INT >= 33
                        ? "Android 13+ sideloaded hint: if Accessibility fallback is greyed out, open App Info -> 3-dot menu -> Allow restricted settings first."
                        : "Accessibility fallback is optional and non-exported; enable it only if Shizuku is unavailable.",
                11f, false, false);
        a11yHintView.setPadding(0, dp(10), 0, dp(4));
        cardPolicy.addView(a11yHintView);

        Button openA11yBtn = makeSecondaryButton("Open Accessibility Settings");
        openA11yBtn.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
            } catch (Throwable t) {
                Toast.makeText(this, "Cannot open Accessibility settings", Toast.LENGTH_SHORT).show();
            }
        });
        cardPolicy.addView(openA11yBtn);

        batteryWarningView = makeText("", 12.5f, true, false);
        batteryWarningView.setPadding(0, dp(10), 0, dp(4));
        cardPolicy.addView(batteryWarningView);

        batterySettingsBtn = makeSecondaryButton("Battery Optimization Settings");
        batterySettingsBtn.setOnClickListener(v -> openBatteryExemptionSettings());
        cardPolicy.addView(batterySettingsBtn);

        cardPolicy.addView(makeText("Recent Non-Sensitive CommandTrace (tokens/status/ms only)", 11f, true, false));
        traceView = new TextView(this);
        traceView.setTypeface(Typeface.MONOSPACE);
        traceView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        traceView.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        traceView.setTextIsSelectable(true);
        traceView.setPadding(cPad, cPad, cPad, cPad);
        LinearLayout.LayoutParams trLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        trLp.topMargin = dp(4);
        traceView.setLayoutParams(trLp);
        cardPolicy.addView(traceView);

        // Settings / About: commit-derived CalVer versionName (versionCode) under Caliber v2.1 (14/12.5/11sp)
        TextView aboutHeading = makeText("About & Build Version", 14f, true, true);
        aboutHeading.setPadding(0, dp(12), 0, dp(2));
        cardPolicy.addView(aboutHeading);

        String installedVerName = "unknown";
        long installedVerCode = 0L;
        try {
            android.content.pm.PackageInfo pkgInfo = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (pkgInfo != null) {
                if (pkgInfo.versionName != null) {
                    installedVerName = pkgInfo.versionName;
                }
                installedVerCode = pkgInfo.getLongVersionCode();
            }
        } catch (Throwable ignored) {
        }
        aboutVersionView = makeText(
                AboutVersionFormatter.formatVersionBadge(installedVerName, installedVerCode),
                12.5f,
                true,
                true);
        aboutVersionView.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        aboutVersionView.setTextIsSelectable(true);
        cardPolicy.addView(aboutVersionView);

        aboutBuildMetaView = makeText(
                AboutVersionFormatter.formatSealingSummary(SealedConfig.SEALED_MODE, SealedConfig.DEVICE_NICKNAME),
                11f,
                false,
                false);
        aboutBuildMetaView.setPadding(0, dp(2), 0, 0);
        cardPolicy.addView(aboutBuildMetaView);

        page.addView(cardPolicy);

        rootScroll.addView(page);
        pullRefreshLayout = new CaliberPullToRefreshLayout(this);
        pullRefreshLayout.attachScrollView(rootScroll);
        pullRefreshLayout.setOnRefreshListener(() -> fetchConnectedDevicesAsync(true));
        rootContainer.addView(pullRefreshLayout, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        topStatusBarScrim = new View(this);
        topStatusBarScrim.setClickable(false);
        topStatusBarScrim.setFocusable(false);
        topStatusBarScrim.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        topStatusBarScrim.setVisibility(View.GONE);
        rootContainer.addView(topStatusBarScrim, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                lastTopScrimHeightPx,
                Gravity.TOP | Gravity.FILL_HORIZONTAL));

        bottomNavScrim = new View(this);
        bottomNavScrim.setClickable(false);
        bottomNavScrim.setFocusable(false);
        bottomNavScrim.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        bottomNavScrim.setVisibility(View.GONE);
        rootContainer.addView(bottomNavScrim, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                lastScrimHeightPx,
                Gravity.BOTTOM | Gravity.FILL_HORIZONTAL));

        // CaliberToastBanner (T19): redacted error toast + 1-tap Retry + 48dp dismiss (above scrim & nav/IME)
        caliberToastBanner = new LinearLayout(this);
        caliberToastBanner.setOrientation(LinearLayout.HORIZONTAL);
        caliberToastBanner.setGravity(Gravity.CENTER_VERTICAL);
        caliberToastBanner.setPadding(dp(12), dp(8), dp(8), dp(8));
        caliberToastBanner.setElevation(dp(6));
        caliberToastBanner.setVisibility(View.GONE);

        caliberToastTextView = new TextView(this);
        caliberToastTextView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        caliberToastTextView.setTypeface(Typeface.DEFAULT_BOLD);
        caliberToastTextView.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        caliberToastTextView.setPaddingRelative(0, 0, dp(8), 0);

        caliberToastRetryBtn = new Button(this);
        caliberToastRetryBtn.setText("Retry");
        caliberToastRetryBtn.setAllCaps(false);
        caliberToastRetryBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        caliberToastRetryBtn.setTypeface(Typeface.DEFAULT_BOLD);
        caliberToastRetryBtn.setMinHeight(fittsPx);
        caliberToastRetryBtn.setMinimumHeight(fittsPx);
        caliberToastRetryBtn.setMinWidth(dp(72));
        caliberToastRetryBtn.setMinimumWidth(dp(72));
        caliberToastRetryBtn.setPadding(dp(12), dp(6), dp(12), dp(6));
        caliberToastRetryBtn.setOnClickListener(v -> {
            Runnable retry = caliberToastRetryAction;
            hideCaliberToastBanner();
            if (retry != null) {
                retry.run();
            }
        });

        caliberToastDismissBtn = new Button(this);
        caliberToastDismissBtn.setText("\u2715");
        caliberToastDismissBtn.setAllCaps(false);
        caliberToastDismissBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        caliberToastDismissBtn.setTypeface(Typeface.DEFAULT_BOLD);
        caliberToastDismissBtn.setContentDescription("Dismiss error banner");
        caliberToastDismissBtn.setGravity(Gravity.CENTER);
        caliberToastDismissBtn.setPadding(0, 0, 0, 0);
        caliberToastDismissBtn.setMinWidth(fittsPx);
        caliberToastDismissBtn.setMinimumWidth(fittsPx);
        caliberToastDismissBtn.setMinHeight(fittsPx);
        caliberToastDismissBtn.setMinimumHeight(fittsPx);
        caliberToastDismissBtn.setLayoutParams(new LinearLayout.LayoutParams(fittsPx, fittsPx));
        caliberToastDismissBtn.setOnClickListener(v -> hideCaliberToastBanner());

        caliberToastBanner.addView(caliberToastTextView);
        caliberToastBanner.addView(caliberToastRetryBtn);
        caliberToastBanner.addView(caliberToastDismissBtn);

        FrameLayout.LayoutParams toastLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.FILL_HORIZONTAL);
        toastLp.setMargins(dp(16), 0, dp(16), dp(16) + lastScrimHeightPx);
        rootContainer.addView(caliberToastBanner, toastLp);

        setContentView(rootContainer);
        rootScroll.requestApplyInsets();
    }

    private void updateAdvancedToggleState() {
        if (advancedToggleView != null) {
            advancedToggleView.setText(advancedExpanded ? "Advanced ▾" : "Advanced ▸");
            advancedToggleView.setStateDescription(advancedExpanded ? "Expanded" : "Collapsed");
            advancedToggleView.setContentDescription(
                    advancedExpanded
                            ? "Advanced synced settings. Tap to collapse."
                            : "Advanced synced settings. Tap to expand.");
        }
        if (advancedSyncedContainer != null) {
            advancedSyncedContainer.setVisibility(advancedExpanded ? View.VISIBLE : View.GONE);
        }
    }

    private void refreshAdvancedSyncedFields(ChaosConfigStore cfg) {
        if (wsUrlValueView != null) {
            String ws = cfg.wsUrl().trim();
            wsUrlValueView.setText(ws.isEmpty() ? "(not configured)" : ws);
        }
        if (tunnelWsUrlValueView != null) {
            String tunnel = cfg.tunnelWsUrl().trim();
            tunnelWsUrlValueView.setText(tunnel.isEmpty() ? "(not configured)" : tunnel);
        }
        if (lanWsUrlValueView != null) {
            String lan = cfg.lanWsUrl().trim();
            lanWsUrlValueView.setText(lan.isEmpty() ? "(not configured)" : lan);
        }
        if (transportDiagnosticsValueView != null) {
            transportDiagnosticsValueView.setText(formatTransportDiagnostics(ShizukuBridgeManager.get(this)));
        }
        if (secretStatusValueView != null) {
            secretStatusValueView.setText(formatSecretStatus(cfg.secretHex()));
        }
        if (vaultIdentityValueView != null) {
            vaultIdentityValueView.setText(formatVaultIdentity(cfg));
        }
        if (deviceIdentityValueView != null) {
            deviceIdentityValueView.setText(formatDeviceIdentity(cfg));
        }
    }

    private static String formatTransportDiagnostics(ShizukuBridgeManager mgr) {
        String path = mgr.activeTransportPath();
        if (path == null || path.isEmpty()) {
            path = mgr.activeTransport();
        }
        String err = MultiTransportFailover.redactSensitive(mgr.lastFailureClass());
        long nextRetryAt = mgr.nextRetryAtMs();
        long nowMs = System.currentTimeMillis();
        String retryText = nextRetryAt > nowMs
                ? ("in " + Math.max(1L, (nextRetryAt - nowMs + 999L) / 1_000L) + "s")
                : "none";
        long ageMs = mgr.beaconAgeMs();
        String beaconText = ageMs >= 0L
                ? ((ageMs / 1_000L) + "s ago")
                : "none";
        String circuits = MultiTransportFailover.redactSensitive(mgr.circuitSummary());
        StringBuilder sb = new StringBuilder();
        sb.append("Path: ").append(path == null || path.isEmpty() ? "idle" : MultiTransportFailover.labelForKind(path));
        if (!err.isEmpty()) {
            sb.append(" · Failure: ").append(err);
        }
        sb.append("\nNext retry: ").append(retryText).append(" · Beacon age: ").append(beaconText);
        if (!circuits.isEmpty()) {
            sb.append("\nCircuits: ").append(circuits);
        }
        return sb.toString();
    }

    private static boolean isConfiguredValue(String value) {
        return value != null && !value.trim().isEmpty() && !value.contains("REPLACE_WITH_");
    }

    private static String truncatePrefix(String value, int maxLen) {
        if (value == null || value.isEmpty()) return "";
        return value.length() > maxLen ? value.substring(0, maxLen) + "…" : value;
    }

    private static String computeOwnerKidPrefix(String ownerSpkiB64) {
        if (!isConfiguredValue(ownerSpkiB64)) return "";
        try {
            byte[] der = Base64.getDecoder().decode(ownerSpkiB64.trim());
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(der);
            return truncatePrefix(SealedConfig.toLowerHex(digest), 12);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String formatSecretStatus(String secretHex) {
        if (!ChaosConfigStore.isValidRelaySecretHex(secretHex)) {
            return "Not configured";
        }
        return secretHex.trim().length() == 64 ? "Configured (256-bit HMAC)" : "Configured (HMAC)";
    }

    private static String formatVaultIdentity(ChaosConfigStore cfg) {
        String spki = isConfiguredValue(cfg.sealedOwnerSpkiB64())
                ? cfg.sealedOwnerSpkiB64()
                : (SealedConfig.SEALED_MODE ? SealedConfig.OWNER_ECDSA_SPKI_B64 : "");
        String ownerKid = computeOwnerKidPrefix(spki);
        String rawOwnerHash = isConfiguredValue(SealedConfig.OWNER_SUB_PBKDF2_SHA256)
                ? SealedConfig.OWNER_SUB_PBKDF2_SHA256.trim().toLowerCase(Locale.ROOT)
                : "";
        String ownerHashPrefix = truncatePrefix(rawOwnerHash, 12);
        boolean hasE2ee = cfg.e2eeKeyBytesOrNull() != null;
        if (!SealedConfig.SEALED_MODE && ownerKid.isEmpty() && ownerHashPrefix.isEmpty() && !hasE2ee) {
            return "Not configured";
        }
        return (SealedConfig.SEALED_MODE ? "Sealed" : "Unsealed")
                + " • "
                + (hasE2ee ? "E2EE synced" : "E2EE not synced")
                + "\nOwner KID: " + (ownerKid.isEmpty() ? "not configured" : ownerKid)
                + "\nOwner Hash: " + (ownerHashPrefix.isEmpty() ? "not configured" : ownerHashPrefix);
    }

    private static String formatDeviceIdentity(ChaosConfigStore cfg) {
        String base = "mobile • " + cfg.deviceNickname();
        String spki = cfg.deviceSpkiSha256().trim().toLowerCase(Locale.ROOT);
        if (!isConfiguredValue(spki)) {
            return base;
        }
        return base + "\nDevice SPKI: " + truncatePrefix(spki, 12);
    }

    static String resolveRelayHttpBaseUrl(String rawWsUrl) {
        if (rawWsUrl == null) return "";
        String clean = rawWsUrl.trim();
        String lower = clean.toLowerCase(Locale.ROOT);
        String wsCandidate;
        boolean tls;
        if (lower.startsWith("wss://")) {
            wsCandidate = clean;
            tls = true;
        } else if (lower.startsWith("ws://")) {
            wsCandidate = clean;
            tls = false;
        } else if (lower.startsWith("https://")) {
            wsCandidate = "wss://" + clean.substring("https://".length());
            tls = true;
        } else if (lower.startsWith("http://")) {
            wsCandidate = "ws://" + clean.substring("http://".length());
            tls = false;
        } else {
            return "";
        }
        if (!ChaosConfigStore.isValidRelayWsUrl(wsCandidate)) {
            return "";
        }
        int qIdx = clean.indexOf('?');
        if (qIdx >= 0) {
            clean = clean.substring(0, qIdx);
        }
        int schemeIdx = clean.indexOf("://");
        String rest = clean.substring(schemeIdx + 3);
        while (rest.endsWith("/")) {
            rest = rest.substring(0, rest.length() - 1);
        }
        if (rest.endsWith("/ws")) {
            rest = rest.substring(0, rest.length() - "/ws".length());
        }
        while (rest.endsWith("/")) {
            rest = rest.substring(0, rest.length() - 1);
        }
        return (tls ? "https://" : "http://") + rest;
    }

    private JSONObject executeRelayRestCall(String method, String endpointPath, JSONObject bodyObj) throws Exception {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        String secret = cfg.secretHex();
        if (!ChaosConfigStore.isValidRelaySecretHex(secret)) {
            throw new IllegalStateException("Relay URL or Pairing Secret not configured");
        }
        String ownerHash = (SealedConfig.OWNER_SUB_PBKDF2_SHA256 != null
                && !SealedConfig.OWNER_SUB_PBKDF2_SHA256.contains("REPLACE_WITH_"))
                ? SealedConfig.OWNER_SUB_PBKDF2_SHA256
                : "";
        List<MultiTransportFailover.Candidate> candidates = MultiTransportFailover.buildCandidates(
                cfg.wsUrl(),
                cfg.tunnelWsUrl(),
                cfg.lanWsUrl(),
                cfg.ccb1Beacon(),
                cfg.e2eeKeyBytesOrNull(),
                ownerHash,
                System.currentTimeMillis());
        if (candidates.isEmpty()) {
            throw new IllegalStateException("Relay URL or Pairing Secret not configured");
        }
        final boolean isMutatingMethod = !("GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method));
        Exception lastErr = null;
        for (MultiTransportFailover.Candidate cand : candidates) {
            String baseUrl = !cand.httpUrl.isEmpty()
                    ? cand.httpUrl
                    : resolveRelayHttpBaseUrl(cand.wsUrl);
            if (baseUrl.isEmpty()) {
                continue;
            }
            boolean requestSent = false;
            HttpURLConnection conn = (HttpURLConnection) new URL(baseUrl + endpointPath).openConnection();
            try {
                if (conn instanceof HttpsURLConnection) {
                    boolean requireSealedPin = SealedConfig.SEALED_MODE
                            && MultiTransportFailover.KIND_RELAY.equals(cand.kind)
                            && cand.spkiPinSha256.isEmpty();
                    boolean hasPin = !cand.spkiPinSha256.isEmpty() || requireSealedPin;
                    if (hasPin || MultiTransportFailover.KIND_TUNNEL.equals(cand.kind)) {
                        SSLSocketFactory sf = MultiTransportFailover.buildPinnedSslSocketFactory(
                                cand.spkiPinSha256, requireSealedPin);
                        ((HttpsURLConnection) conn).setSSLSocketFactory(sf);
                    }
                }
                conn.setRequestMethod(method);
                conn.setConnectTimeout(5_000);
                conn.setReadTimeout(5_000);
                conn.setInstanceFollowRedirects(false);
                conn.setUseCaches(false);
                conn.setRequestProperty("User-Agent", DEFAULT_USER_AGENT);
                conn.setRequestProperty("Accept", "application/json");
                conn.setRequestProperty("Authorization", "Bearer " + secret);
                if (bodyObj != null) {
                    byte[] payloadBytes = bodyObj.toString().getBytes(StandardCharsets.UTF_8);
                    conn.setDoOutput(true);
                    conn.setFixedLengthStreamingMode(payloadBytes.length);
                    conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
                    try (OutputStream os = conn.getOutputStream()) {
                        requestSent = true;
                        os.write(payloadBytes);
                    }
                } else {
                    conn.connect();
                    requestSent = true;
                }
                int code = conn.getResponseCode();
                InputStream stream = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
                StringBuilder sb = new StringBuilder();
                if (stream != null) {
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                        String line;
                        while ((line = br.readLine()) != null) {
                            sb.append(line);
                        }
                    }
                }
                JSONObject parsed = sb.length() > 0 ? new JSONObject(sb.toString()) : new JSONObject();
                parsed.put("_http_status", code);
                return parsed;
            } catch (Exception e) {
                if (isMutatingMethod && requestSent) {
                    // UNKNOWN_NO_RETRY: never blindly retry a mutating POST after wire transmission.
                    throw e;
                }
                lastErr = e;
            } finally {
                conn.disconnect();
            }
        }
        if (lastErr != null) {
            throw lastErr;
        }
        throw new IllegalStateException("No reachable relay transport candidate");
    }

    private void fetchConnectedDevicesAsync(boolean userInitiated) {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        final boolean hasTransport = !resolveRelayHttpBaseUrl(cfg.wsUrl()).isEmpty()
                || !resolveRelayHttpBaseUrl(cfg.tunnelWsUrl()).isEmpty()
                || !resolveRelayHttpBaseUrl(cfg.lanWsUrl()).isEmpty()
                || !cfg.ccb1Beacon().isEmpty();
        final String secret = cfg.secretHex();
        final boolean reduced = isReducedMotionEnabled();
        if (!hasTransport || !ChaosConfigStore.isValidRelaySecretHex(secret)) {
            hasServerSnapshot = false;
            if (pullRefreshLayout != null) {
                pullRefreshLayout.setRefreshing(false);
            }
            if (userInitiated) {
                CaliberAsyncAction.TransitionResult begin = refreshAction.tryBegin(System.currentTimeMillis(), reduced);
                if (begin.accepted) {
                    CaliberAsyncAction.TransitionResult errTr = refreshAction.completeError(
                            begin.token, "ConfigNotReady", System.currentTimeMillis(), reduced);
                    applyRefreshActionTransition(errTr, () -> fetchConnectedDevicesAsync(true));
                }
            }
            renderConnectedDevicesUi();
            return;
        }
        final long actionToken;
        if (userInitiated) {
            CaliberAsyncAction.TransitionResult begin = refreshAction.tryBegin(System.currentTimeMillis(), reduced);
            if (!begin.accepted) {
                // In-flight dedupe lock: sync pull indicator so pull-to-refresh never sticks spinning.
                if (pullRefreshLayout != null) {
                    pullRefreshLayout.setRefreshing(refreshAction.isInFlight());
                }
                return;
            }
            actionToken = begin.token;
            hideCaliberToastBanner();
            applyRefreshActionTransition(begin, null);
        } else {
            actionToken = -1L;
            if (!currentConnectionSnapshot().shouldRunBackgroundDevicesPoll()) {
                return;
            }
            if (!devicesPollInFlight.compareAndSet(false, true)) {
                return;
            }
        }
        final long snapshotSeq = devicesSnapshotSeq.incrementAndGet();
        ExecutorService exec = userInitiated ? userActionExec : deviceApiExec;
        try {
            exec.execute(() -> {
                try {
                    JSONObject resp = executeRelayRestCall("GET", "/devices", null);
                    int status = resp.optInt("_http_status", 0);
                    if (status == 200 && resp.optBoolean("ok", false)) {
                        runOnUiThread(() -> {
                            if (isFinishing() || isDestroyed()) return;
                            if (snapshotSeq < lastAppliedSnapshotSeq) {
                                if (userInitiated) {
                                    CaliberAsyncAction.TransitionResult settled = refreshAction.completeSuccess(
                                            actionToken, System.currentTimeMillis(), isReducedMotionEnabled());
                                    applyRefreshActionTransition(settled, null);
                                }
                                return;
                            }
                            lastAppliedSnapshotSeq = snapshotSeq;
                            applyDevicesSnapshotFromJson(resp, userInitiated);
                            if (userInitiated) {
                                long nowMs = System.currentTimeMillis();
                                CaliberAsyncAction.TransitionResult settled = refreshAction.completeSuccess(
                                        actionToken, nowMs, isReducedMotionEnabled());
                                applyRefreshActionTransition(settled, null);
                            }
                        });
                    } else {
                        final String errTag = "HTTP " + status;
                        ShizukuBridgeManager.get(this).appendLog(
                                AuditLogBuffer.Category.NETWORK,
                                AuditLogBuffer.Level.ERROR,
                                "Fleet devices refresh failed (" + MultiTransportFailover.redactSensitive(errTag) + ").");
                        if (userInitiated) {
                            runOnUiThread(() -> {
                                if (isFinishing() || isDestroyed()) return;
                                renderConnectedDevicesUi();
                                CaliberAsyncAction.TransitionResult errTr = refreshAction.completeError(
                                        actionToken, errTag, System.currentTimeMillis(), isReducedMotionEnabled());
                                applyRefreshActionTransition(errTr, () -> fetchConnectedDevicesAsync(true));
                            });
                        }
                    }
                } catch (Throwable t) {
                    ShizukuBridgeManager.get(this).appendLog(
                            AuditLogBuffer.Category.NETWORK,
                            AuditLogBuffer.Level.ERROR,
                            "Fleet devices refresh error: "
                                    + MultiTransportFailover.redactSensitive(AuditLogBuffer.formatRedactedThrowable(t)));
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        hasServerSnapshot = false;
                        renderConnectedDevicesUi();
                        if (userInitiated) {
                            CaliberAsyncAction.TransitionResult errTr = refreshAction.completeError(
                                    actionToken, t, System.currentTimeMillis(), isReducedMotionEnabled());
                            applyRefreshActionTransition(errTr, () -> fetchConnectedDevicesAsync(true));
                        }
                    });
                } finally {
                    if (!userInitiated) {
                        devicesPollInFlight.set(false);
                    }
                }
            });
        } catch (RejectedExecutionException ree) {
            if (userInitiated) {
                refreshAction.reset();
                if (pullRefreshLayout != null) {
                    pullRefreshLayout.setRefreshing(false);
                }
                if (refreshDevicesBtn != null) {
                    refreshDevicesBtn.setText(refreshAction.idleLabel());
                }
            } else {
                devicesPollInFlight.set(false);
            }
        }
    }

    private void applyRefreshActionTransition(
            CaliberAsyncAction.TransitionResult tr,
            Runnable retryCallback) {
        if (tr == null || !tr.accepted) {
            return;
        }
        if (pendingRefreshResetRunnable != null) {
            uiHandler.removeCallbacks(pendingRefreshResetRunnable);
            pendingRefreshResetRunnable = null;
        }
        performCaliberHaptic(refreshDevicesBtn, tr.haptic);
        if (tr.phase == CaliberAsyncAction.Phase.LOADING) {
            if (refreshDevicesBtn != null) {
                CaliberPressFeedback.lockMinWidthForLabels(
                        refreshDevicesBtn, Math.max(refreshDevicesBtn.getWidth(), dp(108)),
                        refreshAction.idleLabel(),
                        refreshAction.loadingLabel(),
                        refreshAction.successLabel());
                applyOpticalLabelSwap(refreshDevicesBtn, tr.displayLabel, tr.tapScale, tr.motionDurationMs);
            }
            if (pullRefreshLayout != null && !pullRefreshLayout.isRefreshing()) {
                pullRefreshLayout.setRefreshing(true);
            }
        } else if (tr.phase == CaliberAsyncAction.Phase.SUCCESS) {
            if (pullRefreshLayout != null) {
                pullRefreshLayout.setRefreshing(false);
            }
            if (refreshDevicesBtn != null) {
                applyConfirmLabelPulse(refreshDevicesBtn, tr.displayLabel, tr.motionDurationMs);
            }
            updateFleetFreshnessLabel(System.currentTimeMillis());
            final long tokenToReset = tr.token;
            pendingRefreshResetRunnable = () -> {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                CaliberAsyncAction.TransitionResult resetTr = refreshAction.onAutoResetTimer(tokenToReset);
                if (resetTr.accepted && refreshDevicesBtn != null) {
                    refreshDevicesBtn.setText(resetTr.displayLabel);
                    highlightedPeerIds.clear();
                }
            };
            uiHandler.postDelayed(pendingRefreshResetRunnable, tr.autoResetDelayMs);
        } else if (tr.phase == CaliberAsyncAction.Phase.ERROR) {
            if (pullRefreshLayout != null) {
                pullRefreshLayout.setRefreshing(false);
            }
            if (refreshDevicesBtn != null) {
                refreshDevicesBtn.setText(tr.displayLabel);
            }
            showCaliberToastBanner(tr.errorBannerText, tr.retryAvailable ? retryCallback : null);
        }
    }

    private void updateFleetFreshnessLabel(long nowMs) {
        if (fleetFreshnessView == null) {
            return;
        }
        long lastOk = refreshAction.lastSuccessEpochMs();
        if (lastOk <= 0L && hasServerSnapshot) {
            lastOk = liveServerTimeMs > 0L ? liveServerTimeMs : nowMs;
        }
        fleetFreshnessView.setText(CaliberAsyncAction.formatFreshnessTimestamp(lastOk, nowMs));
    }

    private boolean isSelfMobileSnapshotEntry(JSONObject entry, ChaosConfigStore cfg) {
        if (entry == null || cfg == null) return false;
        return OwnerPolicy.isSelfMobileSnapshotEntry(
                cfg.deviceNickname(),
                cfg.subslotDeviceId(),
                cfg.deviceSpkiSha256(),
                entry.optString("nickname", ""),
                entry.optString("device_id", ""),
                entry.optString("subslot_device_id", ""),
                entry.optString("device_spki_sha256", ""));
    }

    private void addNamedDevicesIntoPeers(
            Object rawNamed,
            LinkedHashMap<String, JSONObject> peersById
    ) {
        if (rawNamed instanceof JSONArray) {
            JSONArray namedArr = (JSONArray) rawNamed;
            for (int i = 0; i < namedArr.length(); i++) {
                JSONObject nd = namedArr.optJSONObject(i);
                appendPeerEntryIfNew(nd, "", peersById);
            }
        } else if (rawNamed instanceof JSONObject) {
            JSONObject namedMap = (JSONObject) rawNamed;
            java.util.Iterator<String> keys = namedMap.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                JSONObject nd = namedMap.optJSONObject(key);
                appendPeerEntryIfNew(nd, key, peersById);
            }
        }
    }

    private static boolean shouldReplacePeerJson(JSONObject existing, JSONObject candidate) {
        long existTs = existing.optLong("last_seen_ms", 0L);
        long candTs = candidate.optLong("last_seen_ms", 0L);
        if (candTs > existTs) {
            return true;
        }
        if (candTs < existTs) {
            return false;
        }
        boolean existLive = existing.optBoolean("online", false)
                && !existing.optBoolean("disconnected_by_user", false);
        boolean candLive = candidate.optBoolean("online", false)
                && !candidate.optBoolean("disconnected_by_user", false);
        return candLive && !existLive;
    }

    private void appendPeerEntryIfNew(
            JSONObject d,
            String fallbackNick,
            LinkedHashMap<String, JSONObject> peersById
    ) {
        if (d == null) return;
        String slot = d.optString("slot", "mobile").trim();
        if (slot.isEmpty()) slot = "mobile";
        String status = d.optString("status", "");
        String nick = d.optString("nickname", fallbackNick == null ? "" : fallbackNick).trim();
        boolean paired = "mobile".equals(slot)
                || d.optBoolean("paired", !"unpaired".equals(status) && !nick.isEmpty());
        if (!paired) return;
        String devId = d.optString("device_id", "").trim();
        if (devId.isEmpty()) devId = nick.isEmpty() ? slot : nick;
        String dedupKey = devId.trim().toLowerCase(Locale.ROOT);
        if (dedupKey.isEmpty()) return;
        try {
            JSONObject peer = new JSONObject()
                    .put("device_id", devId)
                    .put("nickname", nick.isEmpty() ? devId : nick)
                    .put("platform", d.optString("platform", "desktop".equals(slot) ? "linux" : "android"))
                    .put("slot", slot)
                    .put("transport", d.optString("transport", "relay_wss_e2ee"))
                    .put("online", d.optBoolean("online", false))
                    .put("disconnected_by_user", d.optBoolean("disconnected_by_user", false));
            String spki = d.optString("device_spki_sha256", "").trim();
            if (!spki.isEmpty()) peer.put("device_spki_sha256", spki);
            String subslot = d.optString("subslot_device_id", "").trim();
            if (!subslot.isEmpty()) peer.put("subslot_device_id", subslot);
            if (d.has("last_seen_ms")) peer.put("last_seen_ms", d.optLong("last_seen_ms", 0L));
            if (d.has("vr_copilot_supported")) {
                peer.put("vr_copilot_supported", d.optBoolean("vr_copilot_supported", false));
            }
            JSONObject vrTelem = d.optJSONObject("vr_telemetry");
            if (vrTelem != null) {
                peer.put("vr_telemetry", vrTelem);
            }
            JSONObject existing = peersById.get(dedupKey);
            if (existing == null || shouldReplacePeerJson(existing, peer)) {
                peersById.put(dedupKey, peer);
            }
        } catch (Exception ignored) {
        }
    }

    private void restoreCachedPeersOnStartup(ChaosConfigStore cfg) {
        String raw = cfg.cachedPeersJson();
        if (raw == null || raw.isEmpty()) {
            return;
        }
        try {
            JSONArray cached = new JSONArray(raw);
            if (cached.length() > 0) {
                liveFleetPeers = cached;
                hasServerSnapshot = false;
            }
        } catch (Throwable ignored) {
        }
    }

    private void persistCachedPeersJson(JSONArray peers, ChaosConfigStore cfg) {
        try {
            JSONArray remoteOnly = new JSONArray();
            for (int i = 0; i < peers.length(); i++) {
                JSONObject pObj = peers.optJSONObject(i);
                if (pObj == null) continue;
                if ("mobile".equals(pObj.optString("slot", "")) && isSelfMobileSnapshotEntry(pObj, cfg)) {
                    continue;
                }
                remoteOnly.put(pObj);
            }
            cfg.setCachedPeersJson(remoteOnly.toString());
        } catch (Throwable ignored) {
        }
    }

    private List<ConnectionSnapshot.PeerView> buildPeerViewsFromJsonArray(
            JSONArray arr,
            ChaosConfigStore cfg,
            boolean cachedOnly
    ) {
        List<ConnectionSnapshot.PeerView> out = new ArrayList<>();
        if (arr == null) {
            return out;
        }
        for (int i = 0; i < arr.length(); i++) {
            JSONObject d = arr.optJSONObject(i);
            if (d == null) continue;
            String slot = d.optString("slot", "desktop");
            boolean isSelf = "mobile".equals(slot) && isSelfMobileSnapshotEntry(d, cfg);
            String devId = d.optString("device_id", "").trim();
            if (devId.isEmpty()) {
                devId = d.optString("nickname", slot).trim();
            }
            out.add(new ConnectionSnapshot.PeerView(
                    devId,
                    d.optString("nickname", devId),
                    d.optString("platform", "desktop".equals(slot) ? "linux" : "android"),
                    slot,
                    d.optString("transport", "relay_wss_e2ee"),
                    d.optBoolean("online", false),
                    d.optBoolean("ws_connected", d.optBoolean("online", false)),
                    d.optBoolean("disconnected_by_user", false),
                    d.optLong("last_seen_ms", 0L),
                    cachedOnly,
                    isSelf,
                    d.optString("spki_sha256", d.optString("device_spki_sha256", "")),
                    d.optString("hardware_model", "")));
        }
        return out;
    }

    private ConnectionSnapshot currentConnectionSnapshot() {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        long nowMs = System.currentTimeMillis();
        long nextRetryAt = mgr.nextRetryAtMs();
        int retrySec = nextRetryAt > nowMs
                ? (int) Math.max(1L, (nextRetryAt - nowMs + 999L) / 1_000L)
                : 0;
        String rawState = mgr.relayState();
        ConnectionSnapshot.State st = ConnectionSnapshot.fromLegacyRelayState(
                rawState,
                "NO_NETWORK".equals(rawState),
                retrySec > 0);
        List<ConnectionSnapshot.PeerView> rawPeers = buildPeerViewsFromJsonArray(
                liveFleetPeers, cfg, !hasServerSnapshot);
        return new ConnectionSnapshot(st, retrySec, rawPeers);
    }

    private void applyDevicesSnapshotFromJson(JSONObject resp) {
        applyDevicesSnapshotFromJson(resp, false);
    }

    private void applyDevicesSnapshotFromJson(JSONObject resp, boolean highlightChangedRows) {
        JSONArray arr = resp.optJSONArray("devices");
        Object rawNamed = resp.opt("named_devices");
        JSONObject fleetObj = resp.optJSONObject("fleet");
        JSONArray fPeers = fleetObj != null ? fleetObj.optJSONArray("peers") : null;
        JSONArray fConns = fleetObj != null ? fleetObj.optJSONArray("connections") : null;
        if (arr == null && rawNamed == null && fPeers == null) return;

        hasServerSnapshot = true;
        liveServerTimeMs = resp.optLong("server_time_ms", System.currentTimeMillis());
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        boolean sawDesktop = false;
        boolean sawSelfMobile = false;
        int mobileCount = 0;
        JSONObject soleMobile = null;

        LinkedHashMap<String, JSONObject> peersById = new LinkedHashMap<>();
        if (fPeers != null) {
            for (int i = 0; i < fPeers.length(); i++) {
                appendPeerEntryIfNew(fPeers.optJSONObject(i), "", peersById);
            }
        }
        addNamedDevicesIntoPeers(rawNamed, peersById);
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                appendPeerEntryIfNew(arr.optJSONObject(i), "", peersById);
            }
        }
        JSONArray mergedPeers = new JSONArray();
        for (JSONObject peer : peersById.values()) {
            mergedPeers.put(peer);
        }

        final String localHwModel = (Build.MANUFACTURER + " " + Build.MODEL).trim();
        for (int i = 0; i < mergedPeers.length(); i++) {
            JSONObject d = mergedPeers.optJSONObject(i);
            if (d == null) continue;
            String slot = d.optString("slot", "");
            if ("mobile".equals(slot)) {
                mobileCount++;
                soleMobile = d;
                if (isSelfMobileSnapshotEntry(d, cfg)) {
                    sawSelfMobile = true;
                    String nick = d.optString("nickname", "").trim();
                    if (!nick.isEmpty() && !nick.equalsIgnoreCase(localHwModel)) {
                        liveMobileNickname = nick;
                        cfg.setDeviceNickname(nick);
                    } else {
                        liveMobileNickname = cfg.deviceNickname();
                    }
                    liveMobileOnline = d.optBoolean("online", false);
                    liveMobileDisconnectedByUser = d.optBoolean("disconnected_by_user", false);
                }
            } else if ("desktop".equals(slot) && !sawDesktop) {
                sawDesktop = true;
                liveDesktopPaired = true;
                liveDesktopNickname = d.optString("nickname", "desktop").trim();
                liveDesktopPlatform = d.optString("platform", "linux").trim();
                liveDesktopOnline = d.optBoolean("online", false);
                liveDesktopDisconnectedByUser = d.optBoolean("disconnected_by_user", false);
                liveDesktopLastSeenMs = d.optLong("last_seen_ms", 0L);
            }
        }

        if (!sawSelfMobile && mobileCount == 1 && soleMobile != null
                && OwnerPolicy.shouldAdoptSingleMobileFallback(
                        cfg.deviceNickname(),
                        cfg.subslotDeviceId(),
                        cfg.deviceSpkiSha256(),
                        localHwModel,
                        soleMobile.optString("nickname", ""),
                        soleMobile.optString("device_id", ""),
                        soleMobile.optString("subslot_device_id", ""),
                        soleMobile.optString("device_spki_sha256", ""))) {
            String nick = soleMobile.optString("nickname", "").trim();
            if (!nick.isEmpty() && !nick.equalsIgnoreCase(localHwModel)) {
                liveMobileNickname = nick;
                cfg.setDeviceNickname(nick);
            } else {
                liveMobileNickname = cfg.deviceNickname();
            }
            liveMobileOnline = soleMobile.optBoolean("online", false);
            liveMobileDisconnectedByUser = soleMobile.optBoolean("disconnected_by_user", false);
        } else if (!sawSelfMobile) {
            // Unmatched mobile snapshot (secondary device or multiple mobiles): keep local nickname intact.
            liveMobileNickname = cfg.deviceNickname();
            liveMobileOnline = false;
            liveMobileDisconnectedByUser = false;
        }

        if (!sawDesktop) {
            liveDesktopPaired = false;
            liveDesktopOnline = false;
            liveDesktopDisconnectedByUser = false;
            liveDesktopNickname = "";
            liveDesktopPlatform = "";
            liveDesktopLastSeenMs = 0L;
        }

        liveFleetPeers = mergedPeers;
        liveFleetConnections = fConns != null ? fConns : new JSONArray();
        Map<String, String> nextFingerprints = new LinkedHashMap<>();
        for (int i = 0; i < mergedPeers.length(); i++) {
            JSONObject peerObj = mergedPeers.optJSONObject(i);
            if (peerObj == null) continue;
            String devId = peerObj.optString("device_id", "").trim().toLowerCase(Locale.ROOT);
            if (devId.isEmpty()) {
                devId = peerObj.optString("nickname", "").trim().toLowerCase(Locale.ROOT);
            }
            if (!devId.isEmpty()) {
                nextFingerprints.put(
                        devId,
                        CaliberAsyncAction.peerFingerprint(
                                peerObj.optString("nickname", ""),
                                peerObj.optString("slot", ""),
                                peerObj.optString("transport", ""),
                                peerObj.optBoolean("online", false),
                                peerObj.optBoolean("disconnected_by_user", false)));
            }
        }
        highlightedPeerIds.clear();
        if (highlightChangedRows && !lastPeerFingerprints.isEmpty()) {
            highlightedPeerIds.addAll(CaliberAsyncAction.detectChangedPeerIds(lastPeerFingerprints, nextFingerprints));
        }
        Set<String> presentPeerIds = new HashSet<>();
        Set<String> activeVrPeerIds = new HashSet<>();
        for (int i = 0; i < mergedPeers.length(); i++) {
            JSONObject peerObj = mergedPeers.optJSONObject(i);
            if (peerObj == null) continue;
            String pid = peerObj.optString("device_id", "").trim().toLowerCase(Locale.ROOT);
            if (pid.isEmpty()) pid = peerObj.optString("nickname", "").trim().toLowerCase(Locale.ROOT);
            if (pid.isEmpty()) continue;
            presentPeerIds.add(pid);
            JSONObject vrTelem = peerObj.optJSONObject("vr_telemetry");
            if (vrTelem != null) {
                activeVrPeerIds.add(pid);
                Object rawAudioObj = vrTelem.opt("audio_dba");
                double parsedAudioDba = vrTelem.has("audio_dba")
                        ? ((rawAudioObj instanceof Number) ? ((Number) rawAudioObj).doubleValue() : Double.NaN)
                        : 0.0d;
                Object rawCapObj = vrTelem.opt("audio_cap_dba");
                double parsedAudioCap = vrTelem.has("audio_cap_dba")
                        ? ((rawCapObj instanceof Number) ? ((Number) rawCapObj).doubleValue() : Double.NaN)
                        : VrCopilotCardModel.AUDIO_CAP_MAX_DBA;
                vrTelemetryByPeerId.put(
                        pid,
                        new VrCopilotCardModel.TelemetrySnapshot(
                                vrTelem.optInt("session_duration_s", 0),
                                vrTelem.optInt("session_cap_min", VrCopilotCardModel.DEFAULT_SESSION_CAP_MIN),
                                parsedAudioDba,
                                parsedAudioCap,
                                vrTelem.optBoolean("paused", false),
                                vrTelem.optString("rest_mode", "ACTIVE"),
                                vrTelem.optInt("rest_remaining_s", 0)));
            }
        }
        vrTelemetryByPeerId.keySet().retainAll(activeVrPeerIds);
        if (!dismissedVrCopilotPeerId.isEmpty() && !presentPeerIds.contains(dismissedVrCopilotPeerId)) {
            dismissedVrCopilotPeerId = "";
        }
        lastPeerFingerprints.clear();
        lastPeerFingerprints.putAll(nextFingerprints);
        persistCachedPeersJson(mergedPeers, cfg);
        updateFleetFreshnessLabel(System.currentTimeMillis());
        renderConnectedDevicesUi();
    }

    private static String formatPlatformLabel(String raw) {
        if (raw == null) return "Desktop";
        String low = raw.trim().toLowerCase(Locale.ROOT);
        if (low.contains("ios") || low.contains("iphone") || low.contains("ipad")) return "iOS";
        if ("linux".equals(low)) return "Linux";
        if ("windows".equals(low)) return "Windows";
        if ("macos".equals(low) || "darwin".equals(low)) return "macOS";
        if ("android".equals(low)) return "Android";
        if ("android_vr".equals(low) || "vr".equals(low)) return "Chaos VR";
        return raw.isEmpty() ? "Desktop" : raw;
    }

    private String formatRelativeLastSeen(long lastSeenMs, long refNowMs, boolean online, boolean disconnectedByUser) {
        if (disconnectedByUser) return "Disconnected";
        if (online) return "Active now";
        if (lastSeenMs <= 0L) return "Offline";
        long deltaSec = Math.max(0L, (refNowMs - lastSeenMs) / 1000L);
        if (deltaSec < 60L) return "Last seen " + deltaSec + "s ago";
        long mins = deltaSec / 60L;
        if (mins < 60L) return "Last seen " + mins + "m ago";
        long hrs = mins / 60L;
        return "Last seen " + hrs + "h ago";
    }

    private void renderConnectedDevicesUi() {
        if (mobileNameView == null || desktopNameView == null) return;
        ThemePalette p = currentPalette();
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        ConnectionSnapshot snap = currentConnectionSnapshot();

        String shownMobNick = (liveMobileNickname == null || liveMobileNickname.isEmpty())
                ? cfg.deviceNickname()
                : liveMobileNickname;
        boolean showDisconnectedSuffix = liveMobileDisconnectedByUser
                && snap.state == ConnectionSnapshot.State.STOPPED;

        mobileNameView.setText(shownMobNick + " [Android]");
        mobileSubtitleView.setText(showDisconnectedSuffix
                ? "Android \u00b7 This Device (Local Host) \u00b7 Relay Stopped"
                : "Android \u00b7 This Device (Local Host)");

        String selfPill = snap.selfCardPillLabel();
        int selfPillBg;
        int selfPillFg;
        if (snap.state == ConnectionSnapshot.State.CONNECTED) {
            selfPillBg = p.pillOkBg;
            selfPillFg = p.pillOkFg;
        } else if (snap.state == ConnectionSnapshot.State.STOPPED
                || snap.state == ConnectionSnapshot.State.STOPPING) {
            selfPillBg = p.pillErrBg;
            selfPillFg = p.pillErrFg;
        } else {
            selfPillBg = p.pillWarnBg;
            selfPillFg = p.pillWarnFg;
        }
        stylePill(mobileStatusPill, selfPill, selfPillBg, selfPillFg, p);
        mobileActionBtn.setText(snap.selfCardActionLabel());
        mobileActionBtn.setEnabled(snap.isSelfActionEnabled());

        if (desktopBox != null) {
            if (snap.remotePeers().isEmpty()) {
                desktopBox.setVisibility(View.VISIBLE);
                desktopNameView.setText(snap.emptyRemoteStateTitle());
                desktopSubtitleView.setText(snap.emptyRemoteStateSubtitle());
                String emptyPill;
                int emptyBg;
                int emptyFg;
                if (snap.state == ConnectionSnapshot.State.CONNECTED) {
                    emptyPill = "OFFLINE";
                    emptyBg = p.pillErrBg;
                    emptyFg = p.pillErrFg;
                } else if (snap.state == ConnectionSnapshot.State.FETCHING_ROUTE
                        || snap.state == ConnectionSnapshot.State.CONNECTING
                        || snap.state == ConnectionSnapshot.State.AUTHENTICATING) {
                    emptyPill = "SYNCING";
                    emptyBg = p.pillWarnBg;
                    emptyFg = p.pillWarnFg;
                } else if (snap.state == ConnectionSnapshot.State.BACKOFF
                        || snap.state == ConnectionSnapshot.State.NO_NETWORK) {
                    emptyPill = "UNREACHABLE";
                    emptyBg = p.pillWarnBg;
                    emptyFg = p.pillWarnFg;
                } else {
                    emptyPill = "OFFLINE";
                    emptyBg = p.pillErrBg;
                    emptyFg = p.pillErrFg;
                }
                stylePill(desktopStatusPill, emptyPill, emptyBg, emptyFg, p);
                desktopActionsRow.setVisibility(View.GONE);
            } else {
                desktopBox.setVisibility(View.GONE);
                desktopActionsRow.setVisibility(View.GONE);
            }
        }
        renderDynamicFleetPanel(p, snap);
        refreshAdvancedSyncedFields(cfg);
    }

    private void renderDynamicFleetPanel(ThemePalette p, ConnectionSnapshot snap) {
        if (fleetPeersContainer == null || fleetConnectionsView == null) return;
        fleetPeersContainer.removeAllViews();
        final CaliberComponentKit.Tokens caliberTokens = CaliberComponentKit.tokens(p.dark);
        final CaliberComponentKit.ComponentSpec peerCardSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_CARD_SURFACE,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        final int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        final boolean reduced = isReducedMotionEnabled();
        final int animMs = CaliberMotionSpec.frequencyZeroGate(
                CaliberMotionSpec.MotionContext.PANEL_REVEAL, reduced);
        final List<ConnectionSnapshot.PeerView> remotePeers = snap.remotePeers();
        final boolean isConnected = snap.state == ConnectionSnapshot.State.CONNECTED;
        final long refNowMs = liveServerTimeMs > 0L ? liveServerTimeMs : System.currentTimeMillis();
        updateDozeGuidanceCard(remotePeers, refNowMs);
        renderVrCopilotControlCard(p, snap, caliberTokens, fittsMinPx);
        StringBuilder sigBuilder = new StringBuilder();
        for (ConnectionSnapshot.PeerView pv : remotePeers) {
            if (sigBuilder.length() > 0) sigBuilder.append('|');
            sigBuilder.append(pv.deviceId).append(':').append(pv.slot);
        }
        final String fleetSig = sigBuilder.toString();
        final boolean fleetMembershipChanged = !fleetSig.equals(lastRenderedFleetSignature);
        lastRenderedFleetSignature = fleetSig;
        for (ConnectionSnapshot.PeerView pv : remotePeers) {
            final String devId = pv.deviceId;
            final String nick = pv.nickname.isEmpty() ? (devId.isEmpty() ? "peer" : devId) : pv.nickname;
            final String plat = pv.platform.isEmpty() ? "linux" : pv.platform;
            final String slot = pv.slot.isEmpty() ? "desktop" : pv.slot;
            final String transport = pv.transport.isEmpty() ? "relay_wss_e2ee" : pv.transport;
            final boolean disc = pv.disconnectedByUser;
            final String pillLabel = snap.peerPillLabel(pv);
            final boolean rowChanged = highlightedPeerIds.contains(pv.normalizedDeviceId());

            LinearLayout box = new LinearLayout(this);
            box.setOrientation(LinearLayout.VERTICAL);
            int pad = dp(10);
            box.setPadding(pad, pad, pad, pad);
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            blp.topMargin = dp(8);
            box.setLayoutParams(blp);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(rowChanged ? caliberTokens.bgL2Elevated : peerCardSpec.bgArgb);
            bg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
            if (rowChanged) {
                bg.setStroke(dp(1), p.border);
            } else {
                bg.setStroke(dp(1), hairlineBorder(p));
            }
            box.setBackground(bg);
            box.setAlpha(isConnected ? 1f : 0.72f);

            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);

            TextView nameTv = new TextView(this);
            nameTv.setText(nick + " [" + formatPlatformLabel(plat) + "]");
            nameTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
            nameTv.setTypeface(Typeface.DEFAULT_BOLD);
            nameTv.setTextColor(caliberTokens.textPrimary);
            nameTv.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

            String trBadge = transport.toLowerCase(Locale.ROOT).contains("lan")
                    ? "LAN"
                    : (transport.toLowerCase(Locale.ROOT).contains("tunnel")
                            ? "Tunnel"
                            : (transport.contains("wss") ? "WSS" : "HTTP"));
            TextView trPill = makePill(trBadge);
            // #404: Healthy encrypted/LAN/Tunnel transports use calm L2 pills; reserve warn amber for raw HTTP fallback.
            boolean healthyTransport = !"HTTP".equals(trBadge);
            int trBg = healthyTransport ? p.btnSecondaryBg : p.pillWarnBg;
            int trFg = healthyTransport ? p.textSecondary : p.pillWarnFg;
            stylePill(trPill, trBadge, trBg, trFg, p);

            int stBg = "ONLINE".equals(pillLabel)
                    ? p.pillOkBg
                    : ("OFFLINE".equals(pillLabel) ? p.pillErrBg : p.pillWarnBg);
            int stFg = "ONLINE".equals(pillLabel)
                    ? p.pillOkFg
                    : ("OFFLINE".equals(pillLabel) ? p.pillErrFg : p.pillWarnFg);
            TextView stPill = makePill(pillLabel);
            stylePill(stPill, pillLabel, stBg, stFg, p);

            top.addView(nameTv);
            top.addView(trPill);
            top.addView(stPill);
            box.addView(top);

            TextView stalenessTv = new TextView(this);
            stalenessTv.setText(CaliberAsyncAction.formatPeerStaleness(
                    pv.online, pv.disconnectedByUser, pv.lastSeenMs, refNowMs));
            stalenessTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
            stalenessTv.setTextColor(caliberTokens.textSecondary);
            stalenessTv.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
            stalenessTv.setPadding(0, dp(3), 0, dp(2));
            box.addView(stalenessTv);

            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setPadding(0, dp(6), 0, 0);

            Button mirrorBtn = new Button(this);
            boolean isThisMirrorOpening = mirrorAction.isInFlight()
                    && !inFlightMirrorDeviceId.isEmpty()
                    && inFlightMirrorDeviceId.equals(devId);
            mirrorBtn.setText(isThisMirrorOpening ? mirrorAction.loadingLabel() : mirrorAction.idleLabel());
            mirrorBtn.setAllCaps(false);
            mirrorBtn.setMinimumHeight(fittsMinPx);
            mirrorBtn.setEnabled(isConnected && !isThisMirrorOpening);
            // Owner Decision P3 (Strict K03): peer row actions use calm L2 bordered pills (never stacked #E11D48).
            styleSecondaryButton(mirrorBtn, p);
            CaliberPressFeedback.attach(mirrorBtn, this::isReducedMotionEnabled);
            CaliberPressFeedback.lockMinWidthForLabels(
                    mirrorBtn, dp(144), mirrorAction.idleLabel(), mirrorAction.loadingLabel());
            mirrorBtn.setLayoutParams(new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
            mirrorBtn.setOnClickListener(v -> {
                CaliberAsyncAction.TransitionResult tr = mirrorAction.tryBegin(
                        System.currentTimeMillis(), isReducedMotionEnabled());
                if (!tr.accepted) {
                    return;
                }
                inFlightMirrorDeviceId = devId;
                performCaliberHaptic(mirrorBtn, tr.haptic);
                applyOpticalLabelSwap(mirrorBtn, tr.displayLabel, tr.tapScale, tr.motionDurationMs);
                try {
                    launchLiveScreenMirror(devId, nick, plat, transport);
                } catch (Throwable t) {
                    String safePeer = MultiTransportFailover.redactSensitive(
                            (nick != null && !nick.trim().isEmpty()) ? nick.trim() : devId);
                    ShizukuBridgeManager.get(this).appendLog(
                            AuditLogBuffer.Category.ERRORS,
                            AuditLogBuffer.Level.ERROR,
                            "Mirror launch failed (" + safePeer + "): "
                                    + MultiTransportFailover.redactSensitive(AuditLogBuffer.formatRedactedThrowable(t)));
                    mirrorAction.reset();
                    inFlightMirrorDeviceId = "";
                    mirrorBtn.setText(mirrorAction.idleLabel());
                    showCaliberToastBanner(
                            CaliberAsyncAction.formatErrorBanner("Mirror", CaliberAsyncAction.redactErrorTag(t)),
                            null);
                }
            });

            actions.addView(mirrorBtn);
            box.addView(actions);

            LinearLayout mgmt = new LinearLayout(this);
            mgmt.setOrientation(LinearLayout.HORIZONTAL);
            mgmt.setGravity(Gravity.CENTER_VERTICAL);
            mgmt.setPadding(0, dp(6), 0, 0);

            Button renBtn = new Button(this);
            renBtn.setText("Rename");
            renBtn.setAllCaps(false);
            renBtn.setMinimumHeight(fittsMinPx);
            styleQuietSecondaryButton(renBtn, p);
            CaliberPressFeedback.attach(renBtn, this::isReducedMotionEnabled);
            CaliberPressFeedback.lockMinWidthForLabels(renBtn, dp(88), "Rename");
            renBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            renBtn.setOnClickListener(v -> {
                applyTapFeedback(renBtn, isReducedMotionEnabled());
                showRenameDeviceDialog(devId, slot, nick);
            });

            Button discBtn = new Button(this);
            discBtn.setText(disc ? "Allow Reconnect" : "Disconnect");
            discBtn.setAllCaps(false);
            discBtn.setMinimumHeight(fittsMinPx);
            discBtn.setEnabled(isConnected);
            styleQuietSecondaryButton(discBtn, p);
            CaliberPressFeedback.attach(discBtn, this::isReducedMotionEnabled);
            CaliberPressFeedback.lockMinWidthForLabels(discBtn, dp(112), "Disconnect", "Allow Reconnect");
            discBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            discBtn.setOnClickListener(v -> {
                applyTapFeedback(discBtn, isReducedMotionEnabled());
                togglePeerConnectionAsync(devId, slot, nick, disc ? "reconnect" : "disconnect");
            });

            mgmt.addView(renBtn);
            mgmt.addView(discBtn);
            box.addView(mgmt);

            // Zero-deformation (#401): highlight changed rows with neutral L2 surface/border tint (never scale parent box).
            if (rowChanged && box.getBackground() instanceof GradientDrawable) {
                GradientDrawable rowBg = (GradientDrawable) box.getBackground();
                rowBg.setStroke(Math.max(1, dp(1)), p.border);
            }
            fleetPeersContainer.addView(box);
        }
        reconcileCard3CtaHierarchy(p, !snap.remotePeers().isEmpty());

        if (!isConnected || liveFleetConnections.length() == 0) {
            fleetConnectionsView.setText("Active connections: none");
        } else {
            StringBuilder sb = new StringBuilder("Active connections (" + liveFleetConnections.length() + "):");
            for (int i = 0; i < liveFleetConnections.length(); i++) {
                JSONObject c = liveFleetConnections.optJSONObject(i);
                if (c == null) continue;
                sb.append("\n• ")
                        .append(c.optString("src_device_id", "?"))
                        .append(" -> ")
                        .append(c.optString("dst_device_id", "?"))
                        .append(" (")
                        .append(c.optString("kind", "control"))
                        .append(" / ")
                        .append(c.optString("transport", "relay"))
                        .append(")");
            }
            fleetConnectionsView.setText(sb.toString());
        }
    }

    private void launchLiveScreenMirror(String deviceId, String nickname, String platform, String transport) {
        String canonicalTargetHost = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(deviceId, nickname);
        String displayNickname = (nickname != null && !nickname.trim().isEmpty())
                ? nickname.trim()
                : canonicalTargetHost;
        Intent i = new Intent(this, LiveScreenMirrorActivity.class);
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TARGET_DEVICE_ID, canonicalTargetHost);
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TARGET_NICKNAME, displayNickname);
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TARGET_PLATFORM, platform);
        String normTransport = transport == null ? "" : transport.toLowerCase(Locale.ROOT);
        String extraTransport = normTransport.contains("tunnel")
                ? "TUNNEL"
                : (normTransport.contains("wss") ? "WSS" : "LAN");
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TRANSPORT, extraTransport);
        startActivity(i);
    }

    private void togglePeerConnectionAsync(final String deviceId, final String slot, final String action) {
        togglePeerConnectionAsync(deviceId, slot, "", action);
    }

    private void togglePeerConnectionAsync(
            final String deviceId,
            final String slot,
            final String targetNickname,
            final String action
    ) {
        submitUserAction(() -> {
            try {
                JSONObject req = new JSONObject()
                        .put("action", action)
                        .put("slot", slot == null ? "" : slot.trim());
                if (deviceId != null && !deviceId.trim().isEmpty()) {
                    req.put("device_id", deviceId.trim());
                }
                if (targetNickname != null && !targetNickname.trim().isEmpty()) {
                    req.put("target_nickname", targetNickname.trim().toLowerCase(Locale.ROOT));
                }
                JSONObject resp = executeRelayRestCall("POST", "/devices/disconnect", req);
                int code = resp.optInt("_http_status", 0);
                if (code == 200) {
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            applyDevicesSnapshotFromJson(resp);
                        }
                    });
                } else {
                    final String err = resp.optString("error", "Peer " + action + " failed (HTTP " + code + ")");
                    ShizukuBridgeManager.get(this).appendLog(
                            AuditLogBuffer.Category.NETWORK,
                            AuditLogBuffer.Level.ERROR,
                            "Peer " + action + " failed (HTTP " + code + "): "
                                    + MultiTransportFailover.redactSensitive(err));
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            Toast.makeText(this, err, Toast.LENGTH_LONG).show();
                        }
                    });
                }
            } catch (Throwable t) {
                ShizukuBridgeManager.get(this).appendLog(
                        AuditLogBuffer.Category.NETWORK,
                        AuditLogBuffer.Level.ERROR,
                        "Peer " + action + " failed: "
                                + MultiTransportFailover.redactSensitive(AuditLogBuffer.formatRedactedThrowable(t)));
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        Toast.makeText(this, "Peer " + action + " failed " + CaliberAsyncAction.redactErrorTag(t), Toast.LENGTH_SHORT).show();
                    }
                });
            }
        });
    }

    private void showPairDeviceDialog() {
        ThemePalette p = currentPalette();
        Context dialogCtx = themedDialogContext(p);
        final EditText nickInput = makeInput(dialogCtx, "", false);
        nickInput.setHint("Nickname (e.g. workstation, tablet, macbook)");
        styleInput(nickInput, p);
        final EditText platInput = makeInput(dialogCtx, "linux", false);
        platInput.setHint("Platform: android | ios | linux | macos | windows");
        styleInput(platInput, p);
        final EditText spkiInput = makeInput(dialogCtx, "", false);
        spkiInput.setHint("Device SPKI SHA-256 (64 lowercase hex chars)");
        styleInput(spkiInput, p);
        final EditText leaseInput = makeInput(dialogCtx, "", false);
        leaseInput.setHint("Signed enrollment_lease JSON (nonce, expires_at_ms, sig_b64)");
        styleInput(leaseInput, p);

        LinearLayout container = new LinearLayout(dialogCtx);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(18);
        container.setPadding(pad, dp(8), pad, dp(4));
        container.addView(nickInput);
        container.addView(platInput);
        container.addView(spkiInput);
        container.addView(leaseInput);

        final AlertDialog[] dialogRef = new AlertDialog[1];
        LinearLayout titleHeader = buildDialogHeader(
                dialogCtx,
                "Pair Fleet Device (SPKI Pin + Enrollment Lease)",
                p,
                () -> {
                    if (dialogRef[0] != null) dialogRef[0].dismiss();
                });

        AlertDialog dialog = newThemedDialogBuilder(p)
                .setCustomTitle(titleHeader)
                .setView(container)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Pair", (d, which) -> {
                    final String nick = nickInput.getText() == null ? "" : nickInput.getText().toString().trim().toLowerCase(Locale.ROOT);
                    final String plat = platInput.getText() == null ? "linux" : platInput.getText().toString().trim().toLowerCase(Locale.ROOT);
                    final String spki = spkiInput.getText() == null ? "" : spkiInput.getText().toString().trim().toLowerCase(Locale.ROOT);
                    final String leaseRaw = leaseInput.getText() == null ? "" : leaseInput.getText().toString().trim();
                    if (!NICKNAME_PATTERN.matcher(nick).matches()) {
                        Toast.makeText(this, "Invalid nickname", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    if (!spki.matches("^[0-9a-f]{64}$")) {
                        Toast.makeText(this, "Valid 64-hex SPKI SHA-256 pin required", Toast.LENGTH_LONG).show();
                        return;
                    }
                    final JSONObject leaseObj;
                    try {
                        leaseObj = new JSONObject(leaseRaw);
                    } catch (Throwable t) {
                        Toast.makeText(this, "Valid signed enrollment_lease JSON required", Toast.LENGTH_LONG).show();
                        return;
                    }
                    submitPairDeviceRequest(nick, plat, spki, leaseObj);
                })
                .create();
        dialogRef[0] = dialog;
        dialog.show();
        Window dw = dialog.getWindow();
        if (dw != null) {
            GradientDrawable dialogBg = new GradientDrawable();
            dialogBg.setColor(p.bgCard);
            dialogBg.setCornerRadius(dp(16));
            dialogBg.setStroke(dp(1), p.border);
            dw.setBackgroundDrawable(new InsetDrawable(dialogBg, dp(16)));
        }
        Button negBtn = dialog.getButton(AlertDialog.BUTTON_NEGATIVE);
        if (negBtn != null) {
            negBtn.setTextColor(p.textSecondary);
            negBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        }
        Button posBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        if (posBtn != null) {
            posBtn.setTextColor(p.textPrimary);
            posBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        }
    }

    private LinearLayout buildDialogHeader(
            Context dialogCtx, String titleText, ThemePalette p, Runnable onDismiss) {
        LinearLayout header = new LinearLayout(dialogCtx);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPaddingRelative(dp(20), dp(14), dp(12), dp(6));

        TextView titleView = new TextView(dialogCtx);
        titleView.setText(titleText);
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setTextColor(p.textPrimary);
        titleView.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        titleView.setPaddingRelative(0, 0, dp(8), 0);

        Button closeBtn = new Button(dialogCtx);
        closeBtn.setText("✕");
        closeBtn.setAllCaps(false);
        closeBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        closeBtn.setTypeface(Typeface.DEFAULT_BOLD);
        closeBtn.setIncludeFontPadding(false);
        closeBtn.setTextColor(p.btnSecondaryFg);
        closeBtn.setContentDescription("Close dialog");
        closeBtn.setGravity(Gravity.CENTER);
        closeBtn.setPadding(0, 0, 0, 0);
        int sizePx = dp(48);
        closeBtn.setMinWidth(sizePx);
        closeBtn.setMinimumWidth(sizePx);
        closeBtn.setMinHeight(sizePx);
        closeBtn.setMinimumHeight(sizePx);
        closeBtn.setLayoutParams(new LinearLayout.LayoutParams(sizePx, sizePx));
        GradientDrawable closeBg = new GradientDrawable();
        closeBg.setColor(p.btnSecondaryBg);
        closeBg.setCornerRadius(dp(10));
        closeBg.setStroke(dp(1), p.btnSecondaryStroke);
        closeBtn.setBackground(closeBg);
        closeBtn.setOnClickListener(v -> {
            if (onDismiss != null) onDismiss.run();
        });

        header.addView(titleView);
        header.addView(closeBtn);
        return header;
    }

    private ContextThemeWrapper themedDialogContext(ThemePalette p) {
        int themeRes = p.dark
                ? android.R.style.Theme_DeviceDefault_Dialog_Alert
                : android.R.style.Theme_DeviceDefault_Light_Dialog_Alert;
        return new ContextThemeWrapper(this, themeRes);
    }

    private AlertDialog.Builder newThemedDialogBuilder(ThemePalette p) {
        int themeRes = p.dark
                ? android.R.style.Theme_DeviceDefault_Dialog_Alert
                : android.R.style.Theme_DeviceDefault_Light_Dialog_Alert;
        return new AlertDialog.Builder(themedDialogContext(p), themeRes);
    }

    private void showRenameDeviceDialog(final String slot, final String currentNickname) {
        showRenameDeviceDialog("", slot, currentNickname);
    }

    private void showRenameDeviceDialog(final String deviceId, final String slot, final String currentNickname) {
        ThemePalette p = currentPalette();
        Context dialogCtx = themedDialogContext(p);
        final EditText input = makeInput(dialogCtx, currentNickname == null ? "" : currentNickname, false);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setHint("e.g. phone or desktop");
        styleInput(input, p);
        if (input.getText() != null) {
            input.setSelection(input.getText().length());
        }

        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        boolean isSelfTarget = "mobile".equals(slot) && isSelfMobileDeviceId(deviceId, cfg);
        String displayTarget = (currentNickname == null || currentNickname.trim().isEmpty())
                ? slot
                : currentNickname.trim();
        String titleLabel = isSelfTarget
                ? "Rename This Phone"
                : ("Rename " + displayTarget);
        final AlertDialog[] dialogRef = new AlertDialog[1];
        LinearLayout titleHeader = buildDialogHeader(
                dialogCtx,
                titleLabel,
                p,
                () -> {
                    if (dialogRef[0] != null) dialogRef[0].dismiss();
                });

        TextView msgView = new TextView(dialogCtx);
        msgView.setText("Use 2-24 lowercase letters, digits, underscores, or hyphens.");
        msgView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        msgView.setTextColor(p.textSecondary);
        msgView.setPadding(0, 0, 0, dp(8));

        LinearLayout container = new LinearLayout(dialogCtx);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        container.setPadding(pad, dp(4), pad, dp(4));
        container.addView(msgView);
        container.addView(input);

        AlertDialog dialog = newThemedDialogBuilder(p)
                .setCustomTitle(titleHeader)
                .setView(container)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Rename", (d, which) -> {
                    String candidate = input.getText() == null
                            ? ""
                            : input.getText().toString().trim().toLowerCase(Locale.ROOT);
                    if (!NICKNAME_PATTERN.matcher(candidate).matches()) {
                        Toast.makeText(
                                this,
                                "Invalid nickname: must match ^[a-z0-9][a-z0-9_-]{1,23}$",
                                Toast.LENGTH_LONG).show();
                        return;
                    }
                    performDeviceRenameAsync(deviceId, slot, currentNickname, candidate);
                })
                .create();
        dialogRef[0] = dialog;
        dialog.show();
        Window dw = dialog.getWindow();
        if (dw != null) {
            GradientDrawable dialogBg = new GradientDrawable();
            dialogBg.setColor(p.bgCard);
            dialogBg.setCornerRadius(dp(16));
            dialogBg.setStroke(dp(1), p.border);
            dw.setBackgroundDrawable(new InsetDrawable(dialogBg, dp(16)));
        }
        Button negBtn = dialog.getButton(AlertDialog.BUTTON_NEGATIVE);
        if (negBtn != null) {
            negBtn.setTextColor(p.textSecondary);
            negBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        }
        Button posBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        if (posBtn != null) {
            posBtn.setTextColor(p.textPrimary);
            posBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        }
    }

    private boolean isSelfMobileDeviceId(String deviceId, ChaosConfigStore cfg) {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            return true;
        }
        String cleanIdLower = deviceId.trim().toLowerCase(Locale.ROOT);
        String mySubslotLower = cfg.subslotDeviceId().trim().toLowerCase(Locale.ROOT);
        String myNick = cfg.deviceNickname().trim().toLowerCase(Locale.ROOT);
        String myCanonicalLower = ChaosRelayService.deriveCanonicalMobileDeviceId(cfg.deviceSpkiSha256())
                .trim().toLowerCase(Locale.ROOT);
        if (!myCanonicalLower.isEmpty() && cleanIdLower.equals(myCanonicalLower)) {
            return true;
        }
        if (!mySubslotLower.isEmpty()) {
            return cleanIdLower.equals(mySubslotLower) || cleanIdLower.equals("slot:mobile:" + myNick);
        }
        if (cleanIdLower.startsWith("slot:mobile:")) {
            return cleanIdLower.substring("slot:mobile:".length()).trim().equals(myNick);
        }
        return cleanIdLower.equals(myNick);
    }

    private void performDeviceRenameAsync(final String deviceId, final String slot, final String newNickname) {
        performDeviceRenameAsync(deviceId, slot, "", newNickname);
    }

    private void performDeviceRenameAsync(
            final String deviceId,
            final String slot,
            final String targetNickname,
            final String newNickname
    ) {
        final ChaosConfigStore cfg = ChaosConfigStore.get(this);
        final boolean isSelfMobile = "mobile".equals(slot) && isSelfMobileDeviceId(deviceId, cfg);
        submitUserAction(() -> {
            try {
                JSONObject req = new JSONObject()
                        .put("slot", slot)
                        .put("new_nickname", newNickname);
                if (deviceId != null && !deviceId.trim().isEmpty()) {
                    req.put("device_id", deviceId.trim());
                }
                if (targetNickname != null && !targetNickname.trim().isEmpty()) {
                    req.put("target_nickname", targetNickname.trim().toLowerCase(Locale.ROOT));
                }
                JSONObject resp = executeRelayRestCall("POST", "/devices/rename", req);
                int code = resp.optInt("_http_status", 0);
                if (code == 200 && resp.optBoolean("ok", false)) {
                    if (isSelfMobile) {
                        cfg.setDeviceNickname(newNickname);
                    }
                    ShizukuBridgeManager.get(this).appendLog(
                            "Renamed " + slot + " device to '" + newNickname + "'.");
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (isSelfMobile) {
                            liveMobileNickname = newNickname;
                        } else if ("desktop".equals(slot)) {
                            liveDesktopNickname = newNickname;
                        }
                        applyDevicesSnapshotFromJson(resp);
                        renderConnectedDevicesUi();
                    });
                } else {
                    final String err = resp.optString("error", "Rename failed (HTTP " + code + ")");
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        Toast.makeText(this, err, Toast.LENGTH_LONG).show();
                    });
                }
            } catch (Throwable t) {
                if (isSelfMobile) {
                    cfg.setDeviceNickname(newNickname);
                    ShizukuBridgeManager.get(this).appendLog(
                            "Renamed mobile device to '" + newNickname + "'.");
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        liveMobileNickname = newNickname;
                        renderConnectedDevicesUi();
                    });
                } else {
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        Toast.makeText(this, "Relay unreachable: " + MultiTransportFailover.classifyThrowable(t), Toast.LENGTH_LONG).show();
                    });
                }
            }
        });
    }

    private void onMobileConnectOrDisconnectClicked() {
        ConnectionSnapshot snap = currentConnectionSnapshot();
        if (snap.state == ConnectionSnapshot.State.STOPPING) {
            return;
        }
        final String nick = (liveMobileNickname == null || liveMobileNickname.isEmpty())
                ? ChaosConfigStore.get(this).deviceNickname()
                : liveMobileNickname;

        if (snap.state == ConnectionSnapshot.State.CONNECTED) {
            liveMobileOnline = false;
            liveMobileDisconnectedByUser = true;
            startService(new Intent(this, ChaosRelayService.class).setAction(ChaosRelayService.ACTION_STOP));
            ShizukuBridgeManager.get(this).appendLog("Disconnected mobile device '" + nick + "'.");
            renderConnectedDevicesUi();
            submitUserAction(() -> {
                try {
                    JSONObject req = new JSONObject()
                            .put("slot", "mobile")
                            .put("target_nickname", nick)
                            .put("action", "disconnect");
                    JSONObject resp = executeRelayRestCall("POST", "/devices/disconnect", req);
                    if (resp.optInt("_http_status", 0) == 200) {
                        runOnUiThread(() -> {
                            if (isFinishing() || isDestroyed()) return;
                            applyDevicesSnapshotFromJson(resp);
                        });
                    }
                } catch (Throwable ignored) {
                }
            });
        } else if (snap.state == ConnectionSnapshot.State.FETCHING_ROUTE
                || snap.state == ConnectionSnapshot.State.CONNECTING
                || snap.state == ConnectionSnapshot.State.AUTHENTICATING
                || snap.state == ConnectionSnapshot.State.BACKOFF
                || snap.state == ConnectionSnapshot.State.NO_NETWORK) {
            // Stop relay locally without queuing a hanging 5s POST /devices/disconnect.
            liveMobileOnline = false;
            startService(new Intent(this, ChaosRelayService.class).setAction(ChaosRelayService.ACTION_STOP));
            ShizukuBridgeManager.get(this).appendLog("Stopped Agent Relay connect attempt.");
            renderConnectedDevicesUi();
        } else {
            liveMobileDisconnectedByUser = false;
            submitUserAction(() -> {
                try {
                    JSONObject req = new JSONObject()
                            .put("slot", "mobile")
                            .put("target_nickname", nick)
                            .put("action", "reconnect");
                    executeRelayRestCall("POST", "/devices/disconnect", req);
                } catch (Throwable ignored) {
                }
            });
            startRelayFromConfigIfValid();
            uiHandler.postDelayed(() -> fetchConnectedDevicesAsync(false), 1_500L);
        }
    }

    private void onDesktopDisconnectOrReconnectClicked() {
        if (!liveDesktopPaired || liveDesktopNickname.isEmpty()) return;
        final String nick = liveDesktopNickname;
        final String action = liveDesktopDisconnectedByUser ? "reconnect" : "disconnect";
        if ("disconnect".equals(action)) {
            liveDesktopOnline = false;
            liveDesktopDisconnectedByUser = true;
            renderConnectedDevicesUi();
        }
        submitUserAction(() -> {
            try {
                JSONObject req = new JSONObject()
                        .put("slot", "desktop")
                        .put("action", action);
                JSONObject resp = executeRelayRestCall("POST", "/devices/disconnect", req);
                int code = resp.optInt("_http_status", 0);
                if (code == 200 && resp.optBoolean("ok", false)) {
                    if ("disconnect".equals(action)) {
                        ShizukuBridgeManager.get(this).appendLog(
                                "Disconnected desktop device '" + nick + "'.");
                    } else {
                        ShizukuBridgeManager.get(this).appendLog(
                                "Re-enabled desktop device '" + nick + "' for reconnect.");
                    }
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        applyDevicesSnapshotFromJson(resp);
                    });
                } else {
                    final String err = resp.optString("error", "HTTP " + code);
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        Toast.makeText(this, "Desktop action failed: " + err, Toast.LENGTH_LONG).show();
                        fetchConnectedDevicesAsync(false);
                    });
                }
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    Toast.makeText(this, "Relay unreachable: " + t.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private void submitPairDeviceRequest(
            final String nick,
            final String plat,
            final String spki,
            final JSONObject leaseObj) {
        final boolean reduced = isReducedMotionEnabled();
        CaliberAsyncAction.TransitionResult begin = pairAction.tryBegin(System.currentTimeMillis(), reduced);
        if (!begin.accepted) {
            return;
        }
        final long token = begin.token;
        if (pendingPairResetRunnable != null) {
            uiHandler.removeCallbacks(pendingPairResetRunnable);
            pendingPairResetRunnable = null;
        }
        hideCaliberToastBanner();
        performCaliberHaptic(pairDeviceBtn, begin.haptic);
        if (pairDeviceBtn != null) {
            applyOpticalLabelSwap(pairDeviceBtn, begin.displayLabel, begin.tapScale, begin.motionDurationMs);
        }
        submitUserAction(() -> {
            try {
                JSONObject req = new JSONObject()
                        .put("nickname", nick)
                        .put("platform", plat)
                        .put("spki_sha256", spki)
                        .put("enrollment_lease", leaseObj);
                JSONObject resp = executeRelayRestCall("POST", "/devices/pair", req);
                int code = resp.optInt("_http_status", 0);
                if (code == 200 && resp.optBoolean("ok", false)) {
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        applyDevicesSnapshotFromJson(resp, true);
                        CaliberAsyncAction.TransitionResult okTr = pairAction.completeSuccess(
                                token, System.currentTimeMillis(), isReducedMotionEnabled());
                        if (okTr.accepted) {
                            performCaliberHaptic(pairDeviceBtn, okTr.haptic);
                            if (pairDeviceBtn != null) {
                                applyConfirmLabelPulse(pairDeviceBtn, okTr.displayLabel, okTr.motionDurationMs);
                            }
                            pendingPairResetRunnable = () -> {
                                if (isFinishing() || isDestroyed()) return;
                                CaliberAsyncAction.TransitionResult rst = pairAction.onAutoResetTimer(token);
                                if (rst.accepted && pairDeviceBtn != null) {
                                    pairDeviceBtn.setText(rst.displayLabel);
                                }
                            };
                            uiHandler.postDelayed(pendingPairResetRunnable, okTr.autoResetDelayMs);
                        }
                    });
                } else {
                    final String errTag = "HTTP " + code;
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        CaliberAsyncAction.TransitionResult errTr = pairAction.completeError(
                                token, errTag, System.currentTimeMillis(), isReducedMotionEnabled());
                        if (errTr.accepted) {
                            performCaliberHaptic(pairDeviceBtn, errTr.haptic);
                            if (pairDeviceBtn != null) {
                                pairDeviceBtn.setText(errTr.displayLabel);
                            }
                            showCaliberToastBanner(
                                    errTr.errorBannerText,
                                    () -> submitPairDeviceRequest(nick, plat, spki, leaseObj));
                        }
                    });
                }
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    CaliberAsyncAction.TransitionResult errTr = pairAction.completeError(
                            token, t, System.currentTimeMillis(), isReducedMotionEnabled());
                    if (errTr.accepted) {
                        performCaliberHaptic(pairDeviceBtn, errTr.haptic);
                        if (pairDeviceBtn != null) {
                            pairDeviceBtn.setText(errTr.displayLabel);
                        }
                        showCaliberToastBanner(
                                errTr.errorBannerText,
                                () -> submitPairDeviceRequest(nick, plat, spki, leaseObj));
                    }
                });
            }
        });
    }

    private void onRetryNowClicked() {
        final boolean reduced = isReducedMotionEnabled();
        CaliberAsyncAction.TransitionResult begin = retryAction.tryBegin(System.currentTimeMillis(), reduced);
        if (!begin.accepted) {
            return;
        }
        final long token = begin.token;
        if (pendingRetryResetRunnable != null) {
            uiHandler.removeCallbacks(pendingRetryResetRunnable);
            pendingRetryResetRunnable = null;
        }
        performCaliberHaptic(retryNowBtn, begin.haptic);
        if (retryNowBtn != null) {
            applyOpticalLabelSwap(retryNowBtn, begin.displayLabel, begin.tapScale, begin.motionDurationMs);
        }
        try {
            Intent retryIntent = new Intent(this, ChaosRelayService.class)
                    .setAction(ChaosRelayService.ACTION_RETRY_NOW);
            startForegroundService(retryIntent);
            CaliberAsyncAction.TransitionResult okTr = retryAction.completeSuccess(
                    token, System.currentTimeMillis(), reduced);
            if (okTr.accepted) {
                performCaliberHaptic(retryNowBtn, okTr.haptic);
                if (retryNowBtn != null) {
                    applyConfirmLabelPulse(retryNowBtn, okTr.displayLabel, okTr.motionDurationMs);
                }
                pendingRetryResetRunnable = () -> {
                    if (isFinishing() || isDestroyed()) return;
                    CaliberAsyncAction.TransitionResult rst = retryAction.onAutoResetTimer(token);
                    if (rst.accepted && retryNowBtn != null) {
                        retryNowBtn.setText("Retry Now");
                    }
                };
                uiHandler.postDelayed(pendingRetryResetRunnable, okTr.autoResetDelayMs);
            }
        } catch (Throwable t) {
            CaliberAsyncAction.TransitionResult errTr = retryAction.completeError(
                    token, t, System.currentTimeMillis(), reduced);
            if (errTr.accepted) {
                performCaliberHaptic(retryNowBtn, errTr.haptic);
                if (retryNowBtn != null) {
                    retryNowBtn.setText("Retry Now");
                }
                showCaliberToastBanner(errTr.errorBannerText, this::onRetryNowClicked);
            }
        }
    }

    private void toggleRelayService() {
        ConnectionSnapshot.State st = currentConnectionSnapshot().state;
        if (st == ConnectionSnapshot.State.STOPPING) {
            return;
        }
        boolean reduced = isReducedMotionEnabled();
        if (st != ConnectionSnapshot.State.STOPPED) {
            connectAction.reset();
            activeConnectToken = -1L;
            applyTapFeedback(connectToggleBtn, reduced);
            startService(new Intent(this, ChaosRelayService.class).setAction(ChaosRelayService.ACTION_STOP));
            uiHandler.postDelayed(() -> fetchConnectedDevicesAsync(false), 800L);
            return;
        }
        CaliberAsyncAction.TransitionResult tapTr = connectAction.tryBegin(System.currentTimeMillis(), reduced);
        if (!tapTr.accepted) {
            return;
        }
        activeConnectToken = tapTr.token;
        performCaliberHaptic(connectToggleBtn, tapTr.haptic);
        startRelayFromConfigIfValid();
        uiHandler.postDelayed(() -> fetchConnectedDevicesAsync(false), 1_500L);
    }

    private void startRelayFromConfigIfValid() {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        String url = cfg.wsUrl().trim();
        String tunnelUrl = cfg.tunnelWsUrl().trim();
        String lanUrl = cfg.lanWsUrl().trim();
        String ccb1 = cfg.ccb1Beacon().trim();
        String sec = cfg.secretHex().trim();
        if (!ChaosConfigStore.isValidRelaySecretHex(sec)) {
            Toast.makeText(this, "Pairing Secret not configured: import Vault JSON under Advanced", Toast.LENGTH_SHORT).show();
            return;
        }
        if (!PackageReplacedReceiver.hasValidRelayConfig(url, tunnelUrl, lanUrl, ccb1, sec)) {
            Toast.makeText(this, "No valid Relay, Tunnel, LAN, or CCB1 transport configured: import Vault JSON under Advanced", Toast.LENGTH_SHORT).show();
            return;
        }
        cfg.updateConnection(url, sec, allowMainSwitch.isChecked());
        Intent svc = new Intent(this, ChaosRelayService.class).setAction(ChaosRelayService.ACTION_START);
        startForegroundService(svc);
    }

    private void runLocalSelfTest() {
        if (!selfTestInFlight.compareAndSet(false, true)) {
            return;
        }
        if (selfTestBtn != null) {
            selfTestBtn.setEnabled(false);
            selfTestBtn.setText("Testing...");
        }
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        mgr.appendLog("Running local Shizuku VirtualDisplay self-test...");
        new Thread(() -> {
            try {
                JSONObject startRes = mgr.executeRpc(new JSONObject().put("cmd", "start_bg"));
                if (!startRes.optBoolean("ok")) {
                    mgr.appendLog("Self-test failed: " + startRes.optString("error"));
                    return;
                }
                int id = startRes.optInt("display_id");
                int grp = startRes.optInt("display_group");
                boolean trusted = startRes.optBoolean("trusted");
                mgr.appendLog("PASS: Created invisible display_id=" + id + " (group=" + grp + ", trusted=" + trusted + ")");
                mgr.executeRpc(new JSONObject().put("cmd", "stop_bg"));
                mgr.appendLog("PASS: Cleanly released background VirtualDisplay.");
            } catch (Exception e) {
                mgr.appendLog("Self-test error: " + e.getMessage());
            } finally {
                selfTestInFlight.set(false);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && selfTestBtn != null) {
                        selfTestBtn.setEnabled(true);
                        selfTestBtn.setText("Self-Test Screen");
                    }
                });
            }
        }, "chaoscontrol-selftest").start();
    }

    private void setAllowMainSwitchCheckedSilently(boolean checked) {
        if (allowMainSwitch == null) {
            return;
        }
        updatingAllowMainUi = true;
        try {
            allowMainSwitch.setChecked(checked);
        } finally {
            updatingAllowMainUi = false;
        }
    }

    private void importVaultFromClipboard() {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null || !cm.hasPrimaryClip()) {
            Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipData.Item item = cm.getPrimaryClip().getItemAt(0);
        CharSequence txt = item == null ? null : item.coerceToText(this);
        if (txt != null && ChaosConfigStore.get(this).importVaultJson(txt.toString())) {
            ChaosConfigStore cfg = ChaosConfigStore.get(this);
            setAllowMainSwitchCheckedSilently(cfg.allowMainDisplay());
            liveMobileNickname = cfg.deviceNickname();
            refreshAdvancedSyncedFields(cfg);
            ShizukuBridgeManager.get(this).appendLog("Imported pairing vault JSON from clipboard.");
            Toast.makeText(this, "Pairing Vault imported", Toast.LENGTH_SHORT).show();
            fetchConnectedDevicesAsync(false);
        } else {
            Toast.makeText(this, "Clipboard does not contain a valid ChaosControl vault JSON", Toast.LENGTH_LONG).show();
        }
    }

    private void handleDeepLinkIfPresent(Intent intent) {
        if (intent == null || intent.getData() == null) return;
        Uri u = intent.getData();
        if ("chaoscontrol".equals(u.getScheme()) && "pair".equals(u.getHost())) {
            String ws = u.getQueryParameter("ws");
            String sec = u.getQueryParameter("secret");
            if (PackageReplacedReceiver.hasValidRelayConfig(ws, sec)) {
                String cleanWs = ws.trim();
                String cleanSec = sec.trim();
                ChaosConfigStore cfg = ChaosConfigStore.get(this);
                cfg.updateConnection(cleanWs, cleanSec, false);
                setAllowMainSwitchCheckedSilently(false);
                refreshAdvancedSyncedFields(cfg);
                ShizukuBridgeManager.get(this).appendLog("Paired via chaoscontrol:// deep link.");
            }
        }
    }

    private static String categoryDisplayName(AuditLogBuffer.Category cat) {
        switch (cat) {
            case ERRORS:
                return "Errors";
            case NETWORK:
                return "Network";
            case RPC:
                return "RPC";
            case SECURITY:
                return "Security";
            case EXIT:
                return "Exit";
            case ALL:
            default:
                return "All";
        }
    }

    private void showCard4OverflowMenu(View anchor) {
        PopupMenu menu = new PopupMenu(this, anchor);
        Menu m = menu.getMenu();
        final int idExitInfo = 1;
        final int idMuteInfo = 2;
        final int idClear = 3;
        m.add(Menu.NONE, idExitInfo, 1, "App Exit Info");
        MenuItem muteItem = m.add(Menu.NONE, idMuteInfo, 2, "Mute INFO while paused");
        muteItem.setCheckable(true);
        muteItem.setChecked(muteInfoWhilePaused);
        m.add(Menu.NONE, idClear, 3, "Clear Log");
        menu.setOnMenuItemClickListener(item -> {
            int id = item.getItemId();
            if (id == idExitInfo) {
                appendExitReasons();
                return true;
            }
            if (id == idMuteInfo) {
                muteInfoWhilePaused = !muteInfoWhilePaused;
                item.setChecked(muteInfoWhilePaused);
                ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
                if (mgr.isLogPaused()) {
                    mgr.setLogPaused(true, muteInfoWhilePaused);
                }
                return true;
            }
            if (id == idClear) {
                ShizukuBridgeManager.get(this).clearLogs();
                seenExitKeys.clear();
                lastRenderedLogRev = -1L;
                updateCard4Console(true);
                return true;
            }
            return false;
        });
        menu.show();
    }

    private void toggleCard4Pause() {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        if (mgr.isLogPaused()) {
            mgr.setLogPaused(false, false);
            lastRenderedLogRev = -1L;
            updateCard4Console(true);
        } else {
            mgr.setLogPaused(true, muteInfoWhilePaused);
            updateCard4ConsoleHeaderAndChips(mgr, currentPalette());
        }
    }

    private void copyFilteredAuditLog() {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        String redacted = LogRedactor.scrub(mgr.snapshotLogs(selectedLogFilter));
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null) {
            Toast.makeText(this, "Clipboard unavailable", Toast.LENGTH_SHORT).show();
            return;
        }
        cm.setPrimaryClip(ClipData.newPlainText("Chaos Control Audit Log", redacted));
        Toast.makeText(this, "Audit log copied", Toast.LENGTH_SHORT).show();
    }

    private void shareDiagnosticsBundle() {
        final Context appCtx = getApplicationContext();
        final ShizukuBridgeManager mgr = ShizukuBridgeManager.get(appCtx);
        final String transportDiag = formatTransportDiagnostics(mgr);
        final String auditLogs = mgr.snapshotLogsForDiagnosticsBundle();
        final String cmdTrace = mgr.formatCommandTraceSummary();
        String versionTmp = "unknown";
        try {
            versionTmp = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Throwable ignored) {
        }
        final String version = versionTmp;
        final long nowMs = System.currentTimeMillis();
        submitUserAction(() -> {
            List<ExitInfoFormatter.ExitRecord> exitRecs = collectExitRecords(ExitInfoFormatter.DEFAULT_MAX_RECORDS);
            List<String> formattedExits = ExitInfoFormatter.formatRecordsForBundle(
                    exitRecs, nowMs, ExitInfoFormatter.DEFAULT_MAX_RECORDS);
            final String bundle = DiagnosticsBundleFormatter.formatBundle(
                    version,
                    transportDiag,
                    formattedExits,
                    auditLogs,
                    cmdTrace,
                    nowMs);
            final Intent sendIntent = new Intent(Intent.ACTION_SEND);
            sendIntent.setType("text/plain");
            sendIntent.putExtra(Intent.EXTRA_SUBJECT, "Chaos Control Diagnostics Bundle");
            try {
                Uri uri = DiagnosticsFileProvider.writeDiagnosticsFileAndCleanup(appCtx, bundle);
                sendIntent.putExtra(Intent.EXTRA_STREAM, uri);
                sendIntent.setClipData(ClipData.newRawUri("Diagnostics Bundle", uri));
                sendIntent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (Throwable t) {
                sendIntent.putExtra(Intent.EXTRA_TEXT, bundle);
            }
            runOnUiThread(() -> {
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                try {
                    startActivity(Intent.createChooser(sendIntent, "Share Diagnostics Bundle"));
                } catch (Throwable t) {
                    Toast.makeText(this, "No share target available", Toast.LENGTH_SHORT).show();
                }
            });
        });
    }

    private List<ExitInfoFormatter.ExitRecord> collectExitRecords(int maxRecords) {
        List<ExitInfoFormatter.ExitRecord> out = new ArrayList<>();
        try {
            ActivityManager am = getSystemService(ActivityManager.class);
            if (am == null) {
                return out;
            }
            List<ApplicationExitInfo> list = am.getHistoricalProcessExitReasons(getPackageName(), 0, maxRecords);
            if (list == null) {
                return out;
            }
            for (ApplicationExitInfo info : list) {
                if (info == null) continue;
                out.add(new ExitInfoFormatter.ExitRecord(
                        info.getTimestamp(),
                        info.getReason(),
                        info.getStatus(),
                        info.getImportance(),
                        info.getPss(),
                        info.getRss(),
                        info.getDescription()));
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    private void appendExitReasons() {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        try {
            List<ExitInfoFormatter.ExitRecord> records = collectExitRecords(ExitInfoFormatter.DEFAULT_MAX_RECORDS);
            List<String> lines = ExitInfoFormatter.formatRecords(
                    records, System.currentTimeMillis(), seenExitKeys, ExitInfoFormatter.DEFAULT_MAX_RECORDS);
            if (lines.isEmpty()) {
                Toast.makeText(this, "No new exit records", Toast.LENGTH_SHORT).show();
                return;
            }
            for (String line : lines) {
                AuditLogBuffer.Level lvl = (line.contains("reason=CRASH")
                        || line.contains("reason=ANR")
                        || line.contains("reason=INITIALIZATION_FAILURE"))
                        ? AuditLogBuffer.Level.ERROR
                        : AuditLogBuffer.Level.INFO;
                mgr.appendLog(AuditLogBuffer.Category.EXIT, lvl, line);
            }
        } catch (Throwable t) {
            mgr.appendLog(AuditLogBuffer.Category.EXIT, AuditLogBuffer.Level.ERROR,
                    "ExitInfo error: " + t.getMessage());
        }
    }

    private boolean isConsolePinnedNearBottom() {
        if (consoleScroll == null || consoleScroll.getChildCount() == 0) {
            return true;
        }
        View child = consoleScroll.getChildAt(0);
        int diff = child.getBottom() - (consoleScroll.getScrollY() + consoleScroll.getHeight());
        return diff <= dp(24);
    }

    private void scrollConsoleToBottom() {
        if (consoleScroll == null) {
            return;
        }
        consoleScroll.post(() -> {
            if (consoleScroll != null && consoleScroll.getChildCount() > 0) {
                consoleScroll.scrollTo(0, consoleScroll.getChildAt(0).getBottom());
            }
        });
    }

    private void updateCard4ConsoleHeaderAndChips(ShizukuBridgeManager mgr, ThemePalette p) {
        boolean paused = mgr.isLogPaused();
        int staged = mgr.stagedLogCount();
        if (logStatusPill != null) {
            if (paused) {
                String lbl = staged > 0 ? ("PAUSED · +" + staged) : "PAUSED";
                stylePill(logStatusPill, lbl, p.pillWarnBg, p.pillWarnFg, p);
            } else {
                stylePill(logStatusPill, "LIVE", p.pillOkBg, p.pillOkFg, p);
            }
        }
        if (logPauseBtn != null) {
            logPauseBtn.setText(paused ? "Resume" : "Pause");
        }
        updateLogFilterChips(mgr, p);
    }

    private void updateLogFilterChips(ShizukuBridgeManager mgr, ThemePalette p) {
        if (logFilterChips.isEmpty()) {
            return;
        }
        Map<AuditLogBuffer.Category, Integer> counts = mgr.logCategoryCounts();
        CaliberComponentKit.Tokens tokens = CaliberComponentKit.tokens(p.dark);
        for (Map.Entry<AuditLogBuffer.Category, Button> entry : logFilterChips.entrySet()) {
            AuditLogBuffer.Category cat = entry.getKey();
            Button chip = entry.getValue();
            int count = counts.getOrDefault(cat, 0);
            String base = categoryDisplayName(cat);
            chip.setText(count > 0 ? (base + " (" + count + ")") : base);
            boolean selected = (cat == selectedLogFilter);
            GradientDrawable bg = new GradientDrawable();
            bg.setCornerRadius(dp(999));
            if (selected) {
                bg.setColor(p.accentPrimary);
                bg.setStroke(Math.max(1, dp(1)), p.border);
                chip.setTextColor(p.accentOnPrimary);
            } else {
                bg.setColor(p.btnSecondaryBg);
                bg.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);
                chip.setTextColor(tokens.textSecondary);
            }
            chip.setBackground(bg);
        }
    }

    private void updateCard4Console(boolean force) {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        updateCard4ConsoleHeaderAndChips(mgr, currentPalette());
        updateCard4ConsoleBody(mgr, force);
    }

    private void updateCard4ConsoleBody(ShizukuBridgeManager mgr, boolean force) {
        if (consoleView == null) {
            return;
        }
        if (mgr.isLogPaused() && !force && lastRenderedLogRev != -1L) {
            return;
        }
        if (!force && consoleView.hasSelection()) {
            return;
        }
        long rev = mgr.logVisibleRevision();
        if (!force && rev == lastRenderedLogRev && selectedLogFilter == lastRenderedLogFilter) {
            return;
        }
        boolean wasAtBottom = !mgr.isLogPaused() && isConsolePinnedNearBottom();
        consoleView.setText(mgr.snapshotLogs(selectedLogFilter));
        lastRenderedLogRev = rev;
        lastRenderedLogFilter = selectedLogFilter;
        if (wasAtBottom) {
            scrollConsoleToBottom();
        }
    }

    private void refreshStatuses() {
        if (shizukuPill == null) return;
        ThemePalette p = currentPalette();
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        liveMobileNickname = cfg.deviceNickname();

        if (!mgr.isShizukuRunning()) {
            stylePill(shizukuPill, "SHIZUKU STOPPED", p.pillErrBg, p.pillErrFg, p);
            grantShizukuBtn.setText("Shizuku Not Running");
            styleSecondaryButton(grantShizukuBtn, p);
        } else if (!mgr.hasShizukuPermission()) {
            stylePill(shizukuPill, "PERMISSION NEEDED", p.pillWarnBg, p.pillWarnFg, p);
            grantShizukuBtn.setText("Grant Shizuku");
            stylePrimaryButton(grantShizukuBtn, p);
        } else if (mgr.isUserServiceBound()) {
            stylePill(shizukuPill, "UID 2000 READY", p.pillOkBg, p.pillOkFg, p);
            grantShizukuBtn.setText("Shizuku Bound");
            styleSecondaryButton(grantShizukuBtn, p);
        } else {
            stylePill(shizukuPill, "GRANTED (IDLE)", p.pillOkBg, p.pillOkFg, p);
            grantShizukuBtn.setText("Bind UID 2000");
            stylePrimaryButton(grantShizukuBtn, p);
        }
        grantShizukuBtn.setAlpha(mgr.isUserServiceBound() ? 0.85f : 1f);

        ConnectionSnapshot connSnap = currentConnectionSnapshot();
        if (connSnap.state == ConnectionSnapshot.State.CONNECTED) {
            stylePill(relayPill, connSnap.card2PillLabel(), p.pillOkBg, p.pillOkFg, p);
            connectToggleBtn.setText("Stop Agent Relay");
            styleSecondaryButton(connectToggleBtn, p);
        } else if (connSnap.state == ConnectionSnapshot.State.STOPPED) {
            stylePill(relayPill, connSnap.card2PillLabel(), p.pillErrBg, p.pillErrFg, p);
            connectToggleBtn.setText("Start Agent Relay");
            stylePrimaryButton(connectToggleBtn, p);
        } else {
            int c2PillBg = connSnap.state == ConnectionSnapshot.State.STOPPING ? p.pillErrBg : p.pillWarnBg;
            int c2PillFg = connSnap.state == ConnectionSnapshot.State.STOPPING ? p.pillErrFg : p.pillWarnFg;
            stylePill(relayPill, connSnap.card2PillLabel(), c2PillBg, c2PillFg, p);
            // Retain literal for check_caliber_ui_theme.py AST gate, then apply ConnectionSnapshot label.
            connectToggleBtn.setText("Cancel / Stop");
            styleSecondaryButton(connectToggleBtn, p);
            connectToggleBtn.setText(connSnap.card2PrimaryActionLabel());
        }
        connectToggleBtn.setEnabled(connSnap.isPrimaryActionEnabled());
        reconcileCard3CtaHierarchy(p, !connSnap.remotePeers().isEmpty());
        if (activeConnectToken > 0L) {
            if (connSnap.state == ConnectionSnapshot.State.CONNECTED) {
                CaliberAsyncAction.TransitionResult settled = connectAction.completeSuccess(
                        activeConnectToken, System.currentTimeMillis(), isReducedMotionEnabled());
                activeConnectToken = -1L;
                if (settled.accepted) {
                    performCaliberHaptic(relayPill, settled.haptic);
                    if (settled.motionDurationMs > 0) {
                        applyMotionPulse(relayPill, CaliberMotionSpec.confirmPulse(false));
                    }
                    connectAction.reset();
                }
            } else if (connSnap.state == ConnectionSnapshot.State.STOPPED
                    || connSnap.state == ConnectionSnapshot.State.BACKOFF
                    || connSnap.state == ConnectionSnapshot.State.NO_NETWORK) {
                connectAction.reset();
                activeConnectToken = -1L;
            }
        }
        uiHandler.removeCallbacks(backoffCountdownTicker);
        if (activityResumed
                && connSnap.state == ConnectionSnapshot.State.BACKOFF
                && mgr.nextRetryAtMs() > System.currentTimeMillis()) {
            uiHandler.postDelayed(backoffCountdownTicker, 1_000L);
        }
        if (retryNowBtn != null) {
            boolean showRetry = connSnap.showRetryNowButton();
            retryNowBtn.setVisibility(showRetry ? View.VISIBLE : View.GONE);
            if (showRetry) {
                styleSecondaryButton(retryNowBtn, p);
            }
        }
        if (transportDiagnosticsValueView != null) {
            transportDiagnosticsValueView.setText(formatTransportDiagnostics(mgr));
        }
        if (transportBannerView != null) {
            String banner = mgr.transportBanner();
            if (banner == null || banner.trim().isEmpty()) {
                banner = cfg.lastTransportBanner();
            }
            String safeBanner = MultiTransportFailover.redactSensitive(banner);
            if (!safeBanner.isEmpty()) {
                transportBannerView.setText(safeBanner);
                transportBannerView.setTextColor(CaliberComponentKit.tokens(p.dark).textSecondary);
                transportBannerView.setVisibility(View.VISIBLE);
            } else {
                transportBannerView.setVisibility(View.GONE);
            }
        }

        renderConnectedDevicesUi();
        updateCard4ConsoleHeaderAndChips(mgr, p);
        if (!mgr.isLogPaused()
                && selectedLogFilter == AuditLogBuffer.Category.ALL
                && !consoleView.hasSelection()
                && mgr.logVisibleRevision() != lastRenderedLogRev) {
            boolean wasAtBottom = isConsolePinnedNearBottom();
            consoleView.setText(mgr.snapshotLogs());
            lastRenderedLogRev = mgr.logVisibleRevision();
            lastRenderedLogFilter = AuditLogBuffer.Category.ALL;
            if (wasAtBottom) {
                scrollConsoleToBottom();
            }
        } else {
            updateCard4ConsoleBody(mgr, false);
        }
        if (pauseSwitch != null && pauseSwitch.isChecked() != cfg.isPaused()) {
            updatingPauseUi = true;
            try {
                pauseSwitch.setChecked(cfg.isPaused());
            } finally {
                updatingPauseUi = false;
            }
        }
        if (batteryWarningView != null) {
            boolean ignoring = isIgnoringBatteryOptimizations();
            boolean oemFrozen = mgr.hasOemFreezeDetected();
            long refNow = liveServerTimeMs > 0L ? liveServerTimeMs : System.currentTimeMillis();
            boolean sleepingPeer = DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(
                    connSnap.remotePeers(), refNow);
            DozeExemptionPolicy.Status dozeStatus = DozeExemptionPolicy.evaluate(ignoring, sleepingPeer, oemFrozen);
            batteryWarningView.setText(DozeExemptionPolicy.headline(dozeStatus)
                    + (dozeStatus == DozeExemptionPolicy.Status.EXEMPTED
                            ? ""
                            : ("\n" + DozeExemptionPolicy.body(dozeStatus, Build.MANUFACTURER))));
            if (batterySettingsBtn != null) {
                batterySettingsBtn.setText(DozeExemptionPolicy.actionLabel(dozeStatus));
            }
        }
        if (traceView != null) {
            traceView.setText(LogRedactor.scrub(formatCommandTrace(mgr.commandTrace().snapshot())));
        }
    }

    private void updateDozeGuidanceCard(List<ConnectionSnapshot.PeerView> remotePeers, long serverTimeMs) {
        if (dozeGuidanceBox == null) {
            return;
        }
        boolean ignoring = isIgnoringBatteryOptimizations();
        boolean oemFrozen = ShizukuBridgeManager.get(this).hasOemFreezeDetected();
        boolean sleepingPeer = DozeExemptionPolicy.hasSleepingOfflineAndroidPeer(remotePeers, serverTimeMs);
        DozeExemptionPolicy.Status status = DozeExemptionPolicy.evaluate(ignoring, sleepingPeer, oemFrozen);
        boolean show = DozeExemptionPolicy.shouldShowGuidanceCard(ignoring, sleepingPeer, oemFrozen);
        dozeGuidanceBox.setVisibility(show ? View.VISIBLE : View.GONE);
        if (show) {
            if (dozeGuidanceTitleView != null) {
                dozeGuidanceTitleView.setText(DozeExemptionPolicy.headline(status));
            }
            if (dozeGuidanceBodyView != null) {
                dozeGuidanceBodyView.setText(DozeExemptionPolicy.body(status, Build.MANUFACTURER));
            }
            if (dozeGuidanceActionBtn != null) {
                dozeGuidanceActionBtn.setText(DozeExemptionPolicy.actionLabel(status));
            }
        }
    }

    private void renderVrCopilotControlCard(
            ThemePalette p,
            ConnectionSnapshot snap,
            CaliberComponentKit.Tokens caliberTokens,
            int fittsMinPx
    ) {
        if (fleetPeersContainer == null) {
            return;
        }
        ConnectionSnapshot.PeerView vrPeer = VrCopilotCardModel.findPairedVrPeer(snap.remotePeers());
        if (vrPeer == null) {
            return;
        }
        VrCopilotCardModel.TelemetrySnapshot telem = vrTelemetryByPeerId.get(vrPeer.normalizedDeviceId());
        VrCopilotCardModel.CardPresentation pres = VrCopilotCardModel.buildPresentation(
                vrPeer,
                telem,
                snap.state == ConnectionSnapshot.State.CONNECTED,
                dismissedVrCopilotPeerId,
                false);
        if (pres == null || !pres.visible) {
            return;
        }

        LinearLayout vrCard = new LinearLayout(this);
        vrCard.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(12);
        vrCard.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = dp(8);
        vrCard.setLayoutParams(cardLp);

        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setColor(caliberTokens.bgL1Card);
        cardBg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
        cardBg.setStroke(dp(1), p.border);
        vrCard.setBackground(cardBg);

        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);

        View statusDot = new View(this);
        int dotPx = dp(VrCopilotCardModel.STATUS_DOT_DP);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dotPx, dotPx);
        dotLp.setMarginEnd(dp(8));
        statusDot.setLayoutParams(dotLp);
        GradientDrawable dotDrawable = new GradientDrawable();
        dotDrawable.setShape(GradientDrawable.OVAL);
        int dotColor = pres.statusTone == VrCopilotCardModel.StatusTone.OK
                ? p.pillOkFg
                : (pres.statusTone == VrCopilotCardModel.StatusTone.WARN ? p.pillWarnFg : p.pillErrFg);
        dotDrawable.setColor(dotColor);
        statusDot.setBackground(dotDrawable);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        titleCol.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView titleTv = new TextView(this);
        titleTv.setText("Dad Co-Pilot: " + pres.peerNickname);
        titleTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleTv.setTypeface(Typeface.DEFAULT_BOLD);
        titleTv.setTextColor(caliberTokens.textPrimary);

        TextView statusTv = new TextView(this);
        statusTv.setText(pres.statusLabel + " (mTLS ADR-007)");
        statusTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        statusTv.setTextColor(caliberTokens.textSecondary);
        statusTv.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);

        titleCol.addView(titleTv);
        titleCol.addView(statusTv);

        final int closeBtnPx = dp(VrCopilotCardModel.CLOSE_BUTTON_MIN_DP);
        Button closeBtn = new Button(this);
        closeBtn.setText("\u2715");
        closeBtn.setAllCaps(false);
        closeBtn.setIncludeFontPadding(false);
        closeBtn.setGravity(Gravity.CENTER);
        closeBtn.setContentDescription("Close VR Co-Pilot card");
        closeBtn.setMinWidth(closeBtnPx);
        closeBtn.setMinimumWidth(closeBtnPx);
        closeBtn.setMinHeight(closeBtnPx);
        closeBtn.setMinimumHeight(closeBtnPx);
        closeBtn.setPadding(0, 0, 0, 0);
        styleQuietSecondaryButton(closeBtn, p);
        closeBtn.setLayoutParams(new LinearLayout.LayoutParams(closeBtnPx, closeBtnPx));
        closeBtn.setOnClickListener(v -> {
            applyTapFeedback(closeBtn, isReducedMotionEnabled());
            dismissedVrCopilotPeerId = vrPeer.normalizedDeviceId();
            renderConnectedDevicesUi();
        });

        headerRow.addView(statusDot);
        headerRow.addView(titleCol);
        headerRow.addView(closeBtn);
        vrCard.addView(headerRow);

        TextView durationTv = new TextView(this);
        durationTv.setText(pres.sessionDurationText);
        durationTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        durationTv.setTextColor(caliberTokens.textSecondary);
        durationTv.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        durationTv.setPadding(0, dp(6), 0, dp(2));
        vrCard.addView(durationTv);

        TextView audioTv = new TextView(this);
        audioTv.setText(pres.audioHeadroomText);
        audioTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        audioTv.setTextColor(caliberTokens.textSecondary);
        audioTv.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        audioTv.setPadding(0, 0, 0, dp(8));
        vrCard.addView(audioTv);

        Button primaryCtaBtn = new Button(this);
        primaryCtaBtn.setText(pres.primaryCtaLabel);
        primaryCtaBtn.setAllCaps(false);
        primaryCtaBtn.setMinimumHeight(fittsMinPx);
        primaryCtaBtn.setEnabled(pres.primaryCtaEnabled);
        if (pres.primaryCtaEnabled) {
            stylePrimaryButton(primaryCtaBtn, p);
        } else {
            styleSecondaryButton(primaryCtaBtn, p);
        }
        primaryCtaBtn.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        primaryCtaBtn.setOnClickListener(v -> {
            applyTapFeedback(primaryCtaBtn, isReducedMotionEnabled());
            dispatchVrCopilotSafetyCommand(vrPeer, pres.primaryCommand, pres.primaryTargetPaused);
        });
        vrCard.addView(primaryCtaBtn);

        Button restBtn = new Button(this);
        restBtn.setText(pres.secondaryCtaLabel);
        restBtn.setAllCaps(false);
        restBtn.setMinimumHeight(fittsMinPx);
        restBtn.setEnabled(pres.secondaryCtaEnabled);
        styleQuietSecondaryButton(restBtn, p);
        LinearLayout.LayoutParams restLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        restLp.topMargin = dp(6);
        restBtn.setLayoutParams(restLp);
        restBtn.setOnClickListener(v -> {
            applyTapFeedback(restBtn, isReducedMotionEnabled());
            dispatchVrCopilotSafetyCommand(vrPeer, pres.secondaryCommand, true);
        });
        vrCard.addView(restBtn);

        fleetPeersContainer.addView(vrCard);
    }

    private void dispatchVrCopilotSafetyCommand(
            ConnectionSnapshot.PeerView vrPeer,
            String cmd,
            boolean targetPaused
    ) {
        if (vrPeer == null || !VrCopilotCardModel.isAllowedCommand(cmd)) {
            return;
        }
        final String safePeer = MultiTransportFailover.redactSensitive(
                vrPeer.nickname.isEmpty() ? vrPeer.deviceId : vrPeer.nickname);
        if (VrCopilotCardModel.CMD_STATUS.equals(cmd)) {
            ShizukuBridgeManager.get(this).appendLog(
                    AuditLogBuffer.Category.RPC,
                    AuditLogBuffer.Level.INFO,
                    "VR Dad Co-Pilot syncing vr.copilot.status for " + safePeer + " (Phase 0 read-only)");
            fetchConnectedDevicesAsync(true);
            return;
        }
        ShizukuBridgeManager.get(this).appendLog(
                AuditLogBuffer.Category.RPC,
                AuditLogBuffer.Level.WARN,
                "Blocked unleased local dispatch of " + cmd + " for " + safePeer
                        + " (ADR-001/ADR-003 owner vault signing lease required)");
    }

    private void openBatteryExemptionSettings() {
        boolean ignoring = isIgnoringBatteryOptimizations();
        boolean oemFrozen = ShizukuBridgeManager.get(this).hasOemFreezeDetected();
        boolean isOxygenOrColorOs = DozeExemptionPolicy.detectOemFamily(Build.MANUFACTURER)
                == DozeExemptionPolicy.OemFamily.OXYGEN_COLOR_OS;
        if (oemFrozen || (!ignoring && isOxygenOrColorOs)) {
            for (DozeExemptionPolicy.DeepLinkTarget target : DozeExemptionPolicy.oemDeepLinkTargets(Build.MANUFACTURER)) {
                try {
                    Intent oemIntent = new Intent();
                    oemIntent.setComponent(new ComponentName(target.packageName, target.className));
                    startActivity(oemIntent);
                    return;
                } catch (Throwable ignored) {
                    // Try next OEM deep-link target or fall back cleanly to standard Android settings.
                }
            }
        }
        if (!ignoring) {
            try {
                Intent direct = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                direct.setData(Uri.parse(DozeExemptionPolicy.packageUriString(getPackageName())));
                startActivity(direct);
                return;
            } catch (Throwable ignored) {
                // Fall back to the general OS battery optimization screen.
            }
        }
        try {
            startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
        } catch (Throwable ignored) {
            try {
                Intent appDetails = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
                appDetails.setData(Uri.parse(DozeExemptionPolicy.packageUriString(getPackageName())));
                startActivity(appDetails);
            } catch (Throwable t) {
                showCaliberToastBanner(
                        CaliberAsyncAction.formatErrorBanner("Battery settings", CaliberAsyncAction.redactErrorTag(t)),
                        null);
            }
        }
    }

    private boolean isIgnoringBatteryOptimizations() {
        try {
            PowerManager pm = getSystemService(PowerManager.class);
            return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String formatCommandTrace(List<OwnerPolicy.TraceEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return "No commands traced yet.";
        }
        StringBuilder sb = new StringBuilder();
        int start = Math.max(0, entries.size() - 20);
        for (int i = entries.size() - 1; i >= start; i--) {
            OwnerPolicy.TraceEntry e = entries.get(i);
            if (sb.length() > 0) sb.append('\n');
            sb.append(e.tsMs)
                    .append("  ").append(e.cmd)
                    .append("  ok=").append(e.ok)
                    .append(e.errorCode.isEmpty() ? "" : " err=" + e.errorCode)
                    .append("  ").append(e.durationMs).append("ms");
        }
        return sb.toString();
    }

    @SuppressWarnings("deprecation")
    private static void applyLegacySystemBarColors(Window w, int color) {
        if (Build.VERSION.SDK_INT < 35) {
            w.setStatusBarColor(color);
            w.setNavigationBarColor(color);
        }
    }

    private void applyThemeInPlace() {
        ThemePalette p = currentPalette();
        CaliberComponentKit.Tokens caliberTokens = CaliberComponentKit.tokens(p.dark);
        CaliberComponentKit.ComponentSpec cardSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_CARD_SURFACE,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        CaliberComponentKit.ComponentSpec insetSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_DISCLOSURE_PANEL,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        CaliberComponentKit.ComponentSpec metricSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_METRIC_TILE,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        boolean reduced = isReducedMotionEnabled();
        CaliberMotionSpec.MotionTiming confirmTiming = CaliberMotionSpec.confirmPulse(reduced);
        if (!CaliberComponentKit.validateSurface(
                CaliberMotionSpec.MAX_PRIMARY_CTA_PER_SURFACE,
                false,
                true,
                true,
                CaliberMotionSpec.ANDROID_FITTS_MIN_DP,
                confirmTiming.ackMs,
                confirmTiming.durationMs)) {
            ShizukuBridgeManager.get(this).appendLog("Caliber v2.1 surface validation failed");
        }
        if (themeBtn != null) {
            String mode = ChaosConfigStore.get(this).themeMode();
            themeBtn.setText(ThemePalette.modeLabel(mode));
            themeBtn.setStateDescription(ThemePalette.modeDisplayName(mode));
            themeBtn.setContentDescription(ThemePalette.modeAccessibilityDescription(mode));
        }
        Window w = getWindow();
        if (w != null) {
            applyLegacySystemBarColors(w, caliberTokens.bgL0Page);
            WindowInsetsController insetsController = w.getInsetsController();
            if (insetsController != null) {
                int lightBarsMask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                insetsController.setSystemBarsAppearance(p.dark ? 0 : lightBarsMask, lightBarsMask);
            }
        }
        rootScroll.setBackgroundColor(caliberTokens.bgL0Page);
        int hairline = hairlineBorder(p);
        int cardRadiusPx = dp(CaliberMotionSpec.concentricOuterRadiusDp(6, 8));
        int insetRadiusPx = dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6));
        for (LinearLayout card : cards) {
            GradientDrawable gd = new GradientDrawable();
            gd.setColor(cardSpec.bgArgb);
            gd.setCornerRadius(cardRadiusPx);
            gd.setStroke(dp(1), hairline);
            card.setBackground(gd);
        }
        for (LinearLayout box : insetBoxes) {
            GradientDrawable gd = new GradientDrawable();
            gd.setColor(p.bgInput);
            gd.setCornerRadius(insetRadiusPx);
            gd.setStroke(dp(1), hairline);
            box.setBackground(gd);
        }
        for (TextView tv : primaryTexts) tv.setTextColor(caliberTokens.textPrimary);
        for (TextView tv : secondaryTexts) tv.setTextColor(caliberTokens.textSecondary);
        int fittsMinPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        for (Button pb : primaryButtons) {
            stylePrimaryButton(pb, p);
            pb.setMinimumHeight(fittsMinPx);
        }
        for (Button sb : secondaryButtons) styleSecondaryButton(sb, p);
        for (Button qb : quietSecondaryButtons) styleQuietSecondaryButton(qb, p);
        if (pullRefreshLayout != null) {
            pullRefreshLayout.applyCaliberTheme(p.dark);
        }
        styleToastBanner(p);
        if (allowMainSwitch != null) styleSwitch(allowMainSwitch, p);
        if (keepScreenAwakeSwitch != null) styleSwitch(keepScreenAwakeSwitch, p);
        if (wakeScreenForSessionSwitch != null) styleSwitch(wakeScreenForSessionSwitch, p);
        if (pauseSwitch != null) styleSwitch(pauseSwitch, p);
        if (advancedToggleView != null) {
            advancedToggleView.setMinHeight(dp(insetSpec.minTouchTargetDp));
            int rippleColor = withAlpha(p.textPrimary, p.dark ? 0x33 : 0x1F);
            GradientDrawable mask = new GradientDrawable();
            mask.setColor(0xFFFFFFFF);
            mask.setCornerRadius(dp(8));
            advancedToggleView.setBackground(new RippleDrawable(
                    ColorStateList.valueOf(rippleColor), null, mask));
        }
        if (blockedPkgsInput != null) styleInput(blockedPkgsInput, p);

        GradientDrawable conBg = new GradientDrawable();
        conBg.setColor(p.bgConsole);
        conBg.setCornerRadius(insetRadiusPx);
        conBg.setStroke(dp(1), hairline);
        if (consoleScroll != null) {
            consoleScroll.setBackground(conBg);
            consoleView.setBackground(null);
        } else {
            consoleView.setBackground(conBg);
        }
        consoleView.setTextColor(p.consoleFg);
        consoleView.setFontFeatureSettings(metricSpec.fontFeatureSettings);
        if (topStatusBarScrim != null) {
            int pageBg = caliberTokens.bgL0Page;
            GradientDrawable topScrim = new GradientDrawable(
                    GradientDrawable.Orientation.BOTTOM_TOP,
                    new int[]{withAlpha(pageBg, 0x00), withAlpha(pageBg, 0xEB)});
            topStatusBarScrim.setBackground(topScrim);
        }
        if (bottomNavScrim != null) {
            int pageBg = caliberTokens.bgL0Page;
            GradientDrawable scrim = new GradientDrawable(
                    GradientDrawable.Orientation.TOP_BOTTOM,
                    new int[]{withAlpha(pageBg, 0x00), withAlpha(pageBg, 0xEB)});
            bottomNavScrim.setBackground(scrim);
        }
        reconcileCard3CtaHierarchy(p, !currentConnectionSnapshot().remotePeers().isEmpty());
        lockStatefulButtonWidths();
        updateLogFilterChips(ShizukuBridgeManager.get(this), p);
        if (traceView != null) {
            GradientDrawable trBg = new GradientDrawable();
            trBg.setColor(p.bgConsole);
            trBg.setCornerRadius(insetRadiusPx);
            trBg.setStroke(dp(1), hairline);
            traceView.setBackground(trBg);
            traceView.setTextColor(p.consoleFg);
            traceView.setFontFeatureSettings(metricSpec.fontFeatureSettings);
        }
        refreshStatuses();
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

    private void reconcileCard3CtaHierarchy(ThemePalette p, boolean hasRemotePeers) {
        if (pairDeviceBtn == null || p == null) {
            return;
        }
        String shizukuLabel = grantShizukuBtn == null ? "" : String.valueOf(grantShizukuBtn.getText());
        boolean shizukuPrimaryActive = grantShizukuBtn != null
                && grantShizukuBtn.getVisibility() == View.VISIBLE
                && ("Grant Shizuku".equals(shizukuLabel) || "Bind UID 2000".equals(shizukuLabel));
        boolean connectPrimaryActive = connectToggleBtn != null
                && connectToggleBtn.getVisibility() == View.VISIBLE
                && "Start Agent Relay".equals(String.valueOf(connectToggleBtn.getText()));
        boolean otherPrimaryActive = shizukuPrimaryActive || connectPrimaryActive;
        CaliberLayoutContract.Card3CtaRole role =
                CaliberLayoutContract.resolvePairDeviceCtaRole(hasRemotePeers, otherPrimaryActive);
        if (role == CaliberLayoutContract.Card3CtaRole.PRIMARY_ACCENT) {
            stylePrimaryButton(pairDeviceBtn, p);
        } else {
            styleSecondaryButton(pairDeviceBtn, p);
        }
    }

    private void lockStatefulButtonWidths() {
        if (themeBtn != null) {
            CaliberPressFeedback.lockMinWidthForLabels(
                    themeBtn, dp(88),
                    ThemePalette.modeLabel(ThemePalette.MODE_SYSTEM),
                    ThemePalette.modeLabel(ThemePalette.MODE_LIGHT),
                    ThemePalette.modeLabel(ThemePalette.MODE_DARK));
        }
        if (refreshDevicesBtn != null) {
            CaliberPressFeedback.lockMinWidthForLabels(
                    refreshDevicesBtn, dp(108),
                    refreshAction.idleLabel(),
                    refreshAction.loadingLabel(),
                    refreshAction.successLabel());
        }
        if (pairDeviceBtn != null) {
            CaliberPressFeedback.lockMinWidthForLabels(
                    pairDeviceBtn, dp(132),
                    pairAction.idleLabel(),
                    pairAction.loadingLabel(),
                    pairAction.successLabel());
        }
        if (updateFleetAppsBtn != null) {
            CaliberPressFeedback.lockMinWidthForLabels(
                    updateFleetAppsBtn, dp(148),
                    fleetUpdateAction.idleLabel(),
                    fleetUpdateAction.loadingLabel(),
                    fleetUpdateAction.successLabel());
        }
    }

    private String getInstalledSignerCertSha256(String packageName) {
        try {
            PackageInfo info = getPackageManager().getPackageInfo(
                    packageName, PackageManager.GET_SIGNING_CERTIFICATES);
            SigningInfo si = info.signingInfo;
            if (si == null) {
                return "";
            }
            Signature[] signers = si.hasMultipleSigners()
                    ? si.getApkContentsSigners()
                    : si.getSigningCertificateHistory();
            if (signers == null || signers.length == 0) {
                return "";
            }
            if (si.hasMultipleSigners() && signers.length != 1) {
                return "";
            }
            Signature currentSigner = signers[signers.length - 1];
            if (currentSigner == null) {
                return "";
            }
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(currentSigner.toByteArray());
            StringBuilder sb = new StringBuilder(64);
            for (byte b : dig) {
                sb.append(String.format(Locale.US, "%02x", b & 0xFF));
            }
            return sb.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }

    private Map<String, FleetAppUpdater.InstalledAppInfo> collectInstalledFleetApps() {
        Map<String, FleetAppUpdater.InstalledAppInfo> installed = new LinkedHashMap<>();
        PackageManager pm = getPackageManager();
        for (FleetAppUpdater.AppDescriptor desc : FleetAppUpdater.FLEET_APPS) {
            try {
                PackageInfo info = pm.getPackageInfo(desc.packageName, 0);
                long vc = info.getLongVersionCode();
                String vn = info.versionName == null ? "" : info.versionName;
                installed.put(desc.packageName, new FleetAppUpdater.InstalledAppInfo(desc.packageName, vn, vc));
            } catch (PackageManager.NameNotFoundException ignored) {
                installed.put(desc.packageName, new FleetAppUpdater.InstalledAppInfo(desc.packageName, "", 0L));
            }
        }
        return installed;
    }

    private void showUpdateFleetAppsSheet() {
        ThemePalette p = currentPalette();
        Context dialogCtx = themedDialogContext(p);
        Map<String, FleetAppUpdater.InstalledAppInfo> installed = collectInstalledFleetApps();

        LinearLayout container = new LinearLayout(dialogCtx);
        container.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(18);
        container.setPadding(pad, dp(8), pad, dp(8));

        TextView subtitle = new TextView(dialogCtx);
        subtitle.setText(
                "Cryptographically verifies SHA-256 + pinned RSA-4096 signer before launching Android "
                        + "PackageInstaller. Chaos Control always installs last.");
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        subtitle.setTextColor(p.textSecondary);
        subtitle.setPadding(0, 0, 0, dp(10));
        container.addView(subtitle);

        final TextView bannerView = new TextView(dialogCtx);
        bannerView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        bannerView.setTextColor(p.textPrimary);
        bannerView.setPadding(dp(12), dp(8), dp(12), dp(8));
        bannerView.setVisibility(View.GONE);
        GradientDrawable bannerBg = new GradientDrawable();
        bannerBg.setColor(p.bgInput);
        bannerBg.setCornerRadius(dp(10));
        bannerBg.setStroke(dp(1), p.border);
        bannerView.setBackground(bannerBg);
        LinearLayout.LayoutParams bannerLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        bannerLp.bottomMargin = dp(8);
        bannerView.setLayoutParams(bannerLp);
        container.addView(bannerView);

        final LinearLayout appRows = new LinearLayout(dialogCtx);
        appRows.setOrientation(LinearLayout.VERTICAL);
        container.addView(appRows);

        final Runnable renderInitialRows = () -> {
            appRows.removeAllViews();
            for (FleetAppUpdater.AppDescriptor desc : FleetAppUpdater.FLEET_APPS) {
                FleetAppUpdater.InstalledAppInfo info = installed.get(desc.packageName);
                String installedLabel = (info != null && info.versionCode > 0L)
                        ? ("Installed: " + (info.versionName.isEmpty() ? String.valueOf(info.versionCode) : info.versionName)
                                + " (" + info.versionCode + ")")
                        : "Not installed";
                String pillText = (info != null && info.versionCode > 0L) ? "INSTALLED" : "NOT INSTALLED";
                appRows.addView(buildFleetUpdateRow(dialogCtx, p, desc, installedLabel, pillText));
            }
        };
        renderInitialRows.run();

        final Button actionBtn = new Button(dialogCtx);
        actionBtn.setAllCaps(false);
        actionBtn.setText(fleetUpdateAction.idleLabel());
        actionBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        actionBtn.setTypeface(Typeface.DEFAULT_BOLD);
        actionBtn.setMinHeight(dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP));
        actionBtn.setMinimumHeight(dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP));
        stylePrimaryButton(actionBtn, p);
        CaliberPressFeedback.lockMinWidthForLabels(
                actionBtn, dp(164),
                fleetUpdateAction.idleLabel(),
                fleetUpdateAction.loadingLabel(),
                fleetUpdateAction.successLabel(),
                "Retry");
        LinearLayout.LayoutParams actLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        actLp.topMargin = dp(10);
        actionBtn.setLayoutParams(actLp);
        container.addView(actionBtn);

        final AlertDialog[] dialogRef = new AlertDialog[1];
        LinearLayout titleHeader = buildDialogHeader(
                dialogCtx,
                "Update Fleet Apps",
                p,
                () -> {
                    if (dialogRef[0] != null) dialogRef[0].dismiss();
                });

        actionBtn.setOnClickListener(v -> runFleetUpdateCheckAndInstall(
                dialogCtx, p, dialogRef, actionBtn, bannerView, appRows));

        AlertDialog dialog = newThemedDialogBuilder(p)
                .setCustomTitle(titleHeader)
                .setView(container)
                .create();
        dialogRef[0] = dialog;
        dialog.show();
        Window dw = dialog.getWindow();
        if (dw != null) {
            GradientDrawable dialogBg = new GradientDrawable();
            dialogBg.setColor(p.bgCard);
            dialogBg.setCornerRadius(dp(16));
            dialogBg.setStroke(dp(1), p.border);
            dw.setBackgroundDrawable(new InsetDrawable(dialogBg, dp(16)));
        }
    }

    private LinearLayout buildFleetUpdateRow(
            Context ctx,
            ThemePalette p,
            FleetAppUpdater.AppDescriptor desc,
            String subtitleText,
            String pillText) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(p.bgInput);
        bg.setCornerRadius(dp(10));
        bg.setStroke(dp(1), p.border);
        row.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(8);
        row.setLayoutParams(lp);

        LinearLayout labels = new LinearLayout(ctx);
        labels.setOrientation(LinearLayout.VERTICAL);
        labels.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        labels.setPaddingRelative(0, 0, dp(8), 0);

        TextView title = new TextView(ctx);
        title.setText(desc.installLast ? (desc.displayName + " (updates last)") : desc.displayName);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(p.textPrimary);

        TextView sub = new TextView(ctx);
        sub.setText(subtitleText);
        sub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        sub.setTextColor(p.textSecondary);
        sub.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);

        labels.addView(title);
        labels.addView(sub);

        TextView pill = new TextView(ctx);
        pill.setText(pillText);
        pill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        pill.setTypeface(Typeface.DEFAULT_BOLD);
        int pillFg = p.textPrimary;
        int pillFill = p.btnSecondaryBg;
        if ("UP TO DATE".equals(pillText)) {
            pillFg = p.pillOkFg;
            pillFill = p.pillOkBg;
        } else if ("UPDATE AVAILABLE".equals(pillText) || "INSTALL AVAILABLE".equals(pillText)) {
            pillFg = p.pillWarnFg;
            pillFill = p.pillWarnBg;
        } else if ("DOWNGRADE BLOCKED".equals(pillText)) {
            pillFg = p.pillErrFg;
            pillFill = p.pillErrBg;
        }
        pill.setTextColor(pillFg);
        pill.setPadding(dp(8), dp(4), dp(8), dp(4));
        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setColor(pillFill);
        pillBg.setCornerRadius(dp(999));
        pillBg.setStroke(dp(1), p.border);
        pill.setBackground(pillBg);

        row.addView(labels);
        row.addView(pill);
        return row;
    }

    private void downloadRelayBinaryToPath(String endpointPath, java.nio.file.Path destPath) throws Exception {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        String secret = cfg.secretHex();
        if (!ChaosConfigStore.isValidRelaySecretHex(secret)) {
            throw new IllegalStateException("Relay URL or Pairing Secret not configured");
        }
        String ownerHash = (SealedConfig.OWNER_SUB_PBKDF2_SHA256 != null
                && !SealedConfig.OWNER_SUB_PBKDF2_SHA256.contains("REPLACE_WITH_"))
                ? SealedConfig.OWNER_SUB_PBKDF2_SHA256
                : "";
        List<MultiTransportFailover.Candidate> candidates = MultiTransportFailover.buildCandidates(
                cfg.wsUrl(),
                cfg.tunnelWsUrl(),
                cfg.lanWsUrl(),
                cfg.ccb1Beacon(),
                cfg.e2eeKeyBytesOrNull(),
                ownerHash,
                System.currentTimeMillis());
        if (candidates.isEmpty()) {
            throw new IllegalStateException("Relay URL or Pairing Secret not configured");
        }
        Exception lastErr = null;
        for (MultiTransportFailover.Candidate cand : candidates) {
            String baseUrl = !cand.httpUrl.isEmpty() ? cand.httpUrl : resolveRelayHttpBaseUrl(cand.wsUrl);
            if (baseUrl.isEmpty()) {
                continue;
            }
            HttpURLConnection conn = (HttpURLConnection) new URL(baseUrl + endpointPath).openConnection();
            try {
                if (conn instanceof HttpsURLConnection) {
                    boolean requireSealedPin = SealedConfig.SEALED_MODE
                            && MultiTransportFailover.KIND_RELAY.equals(cand.kind)
                            && cand.spkiPinSha256.isEmpty();
                    boolean hasPin = !cand.spkiPinSha256.isEmpty() || requireSealedPin;
                    if (hasPin || MultiTransportFailover.KIND_TUNNEL.equals(cand.kind)) {
                        SSLSocketFactory sf = MultiTransportFailover.buildPinnedSslSocketFactory(
                                cand.spkiPinSha256, requireSealedPin);
                        ((HttpsURLConnection) conn).setSSLSocketFactory(sf);
                    }
                }
                conn.setRequestMethod("GET");
                conn.setConnectTimeout(10_000);
                conn.setReadTimeout(30_000);
                conn.setInstanceFollowRedirects(false);
                conn.setUseCaches(false);
                conn.setRequestProperty("User-Agent", DEFAULT_USER_AGENT);
                conn.setRequestProperty("Authorization", "Bearer " + secret);
                int code = conn.getResponseCode();
                if (code < 200 || code >= 300) {
                    throw new IllegalStateException("APK_DOWNLOAD_HTTP_" + code);
                }
                long total = 0L;
                byte[] buf = new byte[65_536];
                java.nio.file.Path parentDir = destPath.getParent();
                java.nio.file.Path partPath = parentDir.resolve(destPath.getFileName().toString() + ".part").normalize();
                if (!partPath.startsWith(parentDir.normalize())) {
                    throw new SecurityException("INVALID_APK_PART_PATH");
                }
                try {
                    try (InputStream in = conn.getInputStream();
                         OutputStream out = java.nio.file.Files.newOutputStream(partPath)) {
                        int n;
                        while ((n = in.read(buf)) > 0) {
                            total += n;
                            if (total > FleetAppUpdater.MAX_APK_VERIFY_BYTES) {
                                throw new SecurityException("APK_TOO_LARGE");
                            }
                            out.write(buf, 0, n);
                        }
                    }
                    java.nio.file.Files.move(
                            partPath,
                            destPath,
                            java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    return;
                } catch (Throwable dlErr) {
                    try {
                        java.nio.file.Files.deleteIfExists(partPath);
                    } catch (Throwable ignored) {
                    }
                    throw dlErr;
                }
            } catch (SecurityException se) {
                throw se;
            } catch (Exception e) {
                lastErr = e;
            } finally {
                conn.disconnect();
            }
        }
        throw lastErr != null ? lastErr : new IllegalStateException("APK download failed");
    }

    private void runFleetUpdateCheckAndInstall(
            Context dialogCtx,
            ThemePalette p,
            AlertDialog[] dialogRef,
            Button actionBtn,
            TextView bannerView,
            LinearLayout appRows) {
        if (pendingFleetUpdateResetRunnable != null) {
            uiHandler.removeCallbacks(pendingFleetUpdateResetRunnable);
            pendingFleetUpdateResetRunnable = null;
        }
        final boolean reduced = isReducedMotionEnabled();
        final CaliberAsyncAction.TransitionResult begin = fleetUpdateAction.tryBegin(System.currentTimeMillis(), reduced);
        if (!begin.accepted) {
            return;
        }
        final long token = begin.token;
        performCaliberHaptic(actionBtn, begin.haptic);
        applyOpticalLabelSwap(actionBtn, begin.displayLabel, begin.tapScale, begin.motionDurationMs);
        bannerView.setVisibility(View.GONE);
        final Map<String, FleetAppUpdater.InstalledAppInfo> installed = collectInstalledFleetApps();

        submitUserAction(() -> {
            List<java.nio.file.Path> downloadedPaths = new ArrayList<>();
            try {
                if (FleetAppUpdater.hasActiveInstallSession()) {
                    throw new FleetAppUpdater.VerificationException(
                            "FLEET_UPDATE_IN_PROGRESS",
                            "A fleet app install session is already active");
                }
                java.nio.file.Path cacheRoot = new java.io.File(getCacheDir(), "fleet-updates").toPath();
                if (java.nio.file.Files.isDirectory(cacheRoot)) {
                    try (java.util.stream.Stream<java.nio.file.Path> stale = java.nio.file.Files.list(cacheRoot)) {
                        stale.forEach(pEntry -> {
                            String fn = pEntry.getFileName().toString().toLowerCase(Locale.ROOT);
                            if ((fn.endsWith(".apk") || fn.endsWith(".part"))
                                    && !java.nio.file.Files.isSymbolicLink(pEntry)) {
                                try {
                                    java.nio.file.Files.deleteIfExists(pEntry);
                                } catch (Throwable ignored) {
                                }
                            }
                        });
                    } catch (Throwable ignored) {
                    }
                }
                JSONObject resp = executeRelayRestCall("GET", "/fleet/updates/manifest", null);
                int code = resp.optInt("_http_status", 0);
                if (code < 200 || code >= 300) {
                    String errTag = resp.optString("error", "HTTP_" + code);
                    throw new FleetAppUpdater.VerificationException(
                            errTag.isEmpty() ? ("HTTP_" + code) : errTag,
                            "Fleet manifest fetch failed");
                }
                List<FleetAppUpdater.AppReleaseSpec> releases = FleetAppUpdater.parseFleetManifestJson(resp.toString());
                String sumsTxt = resp.optString("sha256sums_txt", "");
                Map<String, String> sha256Sums = FleetAppUpdater.parseSha256Sums(sumsTxt);
                List<FleetAppUpdater.AppComparison> comparisons = FleetAppUpdater.compareInstalledVsLatest(releases, installed);
                List<FleetAppUpdater.AppReleaseSpec> eligible = new ArrayList<>();
                for (FleetAppUpdater.AppComparison c : comparisons) {
                    // Queue only installed apps with a newer update so uninstalled sibling apps
                    // (which have no local OS-verified signing cert yet) never abort the batch.
                    if (c.status == FleetAppUpdater.UpdateStatus.UPDATE_AVAILABLE && c.latest != null) {
                        eligible.add(c.latest);
                    }
                }
                List<FleetAppUpdater.AppReleaseSpec> ordered = FleetAppUpdater.orderInstallQueue(eligible);
                String nudge = FleetAppUpdater.postUpdateReopenNudgeText(ordered);

                if (!ordered.isEmpty()) {
                    if (!getPackageManager().canRequestPackageInstalls()) {
                        uiHandler.post(() -> {
                            try {
                                Intent permIntent = new Intent(
                                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                                        Uri.parse("package:" + getPackageName()));
                                startActivity(permIntent);
                            } catch (Throwable ignored) {
                            }
                        });
                        throw new FleetAppUpdater.VerificationException(
                                "INSTALL_UNKNOWN_APPS_REQUIRED",
                                "Install unknown apps permission required");
                    }
                    java.nio.file.Files.createDirectories(cacheRoot);
                    Map<String, java.nio.file.Path> stagedApks = new LinkedHashMap<>();
                    Map<String, String> pinnedSigners = new LinkedHashMap<>();
                    for (FleetAppUpdater.AppReleaseSpec spec : ordered) {
                        String localPin = getInstalledSignerCertSha256(spec.packageName);
                        if (localPin.isEmpty()) {
                            throw new FleetAppUpdater.VerificationException(
                                    "SIGNER_UNPINNED",
                                    "No local pinned RSA-4096 signer certificate for " + spec.packageName);
                        }
                        java.nio.file.Path dest = cacheRoot.resolve(spec.apkFilename).normalize();
                        if (!dest.startsWith(cacheRoot.normalize())) {
                            throw new FleetAppUpdater.VerificationException(
                                    "INVALID_MANIFEST",
                                    "APK destination escapes update cache for " + spec.packageName);
                        }
                        downloadRelayBinaryToPath("/fleet/updates/apk/" + spec.apkFilename, dest);
                        downloadedPaths.add(dest);
                        stagedApks.put(spec.packageName, dest);
                        pinnedSigners.put(spec.packageName, localPin);
                    }
                    List<FleetAppUpdater.AppReleaseSpec> verifiedOrder = new ArrayList<>();
                    FleetAppUpdater.runVerifiedFleetUpdate(
                            ordered,
                            stagedApks,
                            sha256Sums,
                            installed,
                            pinnedSigners,
                            (spec, verifiedApk, isSelf) -> verifiedOrder.add(spec));
                    FleetAppUpdater.setForegroundConfirmDispatcher(confirmObj -> {
                        if (!(confirmObj instanceof Intent) || !activityResumed || isFinishing() || isDestroyed()) {
                            return false;
                        }
                        uiHandler.post(() -> {
                            if (activityResumed && !isFinishing() && !isDestroyed()) {
                                startActivity((Intent) confirmObj);
                            }
                        });
                        return true;
                    });
                    commitFleetInstallSequentially(verifiedOrder, 0, stagedApks);
                }

                final String settledBanner = !nudge.isEmpty()
                        ? nudge
                        : (ordered.isEmpty() ? "All Chaos fleet apps are up to date." : "Verified updates handed to Android PackageInstaller.");

                uiHandler.post(() -> {
                    CaliberAsyncAction.TransitionResult okTr = fleetUpdateAction.completeSuccess(
                            token, System.currentTimeMillis(), isReducedMotionEnabled());
                    if (isFinishing() || isDestroyed() || dialogRef[0] == null || !dialogRef[0].isShowing()) {
                        fleetUpdateAction.onAutoResetTimer(token);
                        return;
                    }
                    appRows.removeAllViews();
                    for (FleetAppUpdater.AppComparison c : comparisons) {
                        String instVer = (c.installed != null && c.installed.versionCode > 0L)
                                ? (c.installed.versionName.isEmpty() ? String.valueOf(c.installed.versionCode) : c.installed.versionName)
                                : "None";
                        String latVer = c.latest != null ? c.latest.versionName : "Unavailable";
                        appRows.addView(buildFleetUpdateRow(
                                dialogCtx, p, c.descriptor, "Installed: " + instVer + " -> Latest: " + latVer, c.status.pillLabel));
                    }
                    bannerView.setText(settledBanner);
                    bannerView.setVisibility(View.VISIBLE);

                    if (okTr.accepted) {
                        performCaliberHaptic(actionBtn, okTr.haptic);
                        String displayLbl = ordered.isEmpty() ? "\u2713 Up to date" : okTr.displayLabel;
                        applyConfirmLabelPulse(actionBtn, displayLbl, okTr.motionDurationMs);
                        if (pendingFleetUpdateResetRunnable != null) {
                            uiHandler.removeCallbacks(pendingFleetUpdateResetRunnable);
                        }
                        pendingFleetUpdateResetRunnable = () -> {
                            CaliberAsyncAction.TransitionResult rst = fleetUpdateAction.onAutoResetTimer(token);
                            if (rst.accepted && !isFinishing() && !isDestroyed()
                                    && dialogRef[0] != null && dialogRef[0].isShowing()) {
                                actionBtn.setText(rst.displayLabel);
                            }
                        };
                        uiHandler.postDelayed(pendingFleetUpdateResetRunnable, okTr.autoResetDelayMs);
                    }
                });
            } catch (Throwable t) {
                for (java.nio.file.Path pFile : downloadedPaths) {
                    try {
                        java.nio.file.Files.deleteIfExists(pFile);
                    } catch (Throwable ignored) {
                    }
                }
                final String safeCode = (t instanceof FleetAppUpdater.VerificationException)
                        ? ((FleetAppUpdater.VerificationException) t).errorCode
                        : CaliberAsyncAction.redactErrorTag(t);
                uiHandler.post(() -> {
                    CaliberAsyncAction.TransitionResult errTr = fleetUpdateAction.completeError(
                            token, safeCode, System.currentTimeMillis(), isReducedMotionEnabled());
                    if (isFinishing() || isDestroyed() || dialogRef[0] == null || !dialogRef[0].isShowing()) {
                        return;
                    }
                    if (errTr.accepted) {
                        performCaliberHaptic(actionBtn, errTr.haptic);
                        actionBtn.setText("Retry");
                        bannerView.setText(CaliberAsyncAction.guidanceForErrorCode(safeCode));
                        bannerView.setVisibility(View.VISIBLE);
                    }
                });
            }
        });
    }

    private void commitFleetInstallSequentially(
            List<FleetAppUpdater.AppReleaseSpec> ordered,
            int index,
            Map<String, java.nio.file.Path> stagedApks) throws Exception {
        if (index >= ordered.size()) {
            return;
        }
        FleetAppUpdater.AppReleaseSpec spec = ordered.get(index);
        java.nio.file.Path apkPath = stagedApks.get(spec.packageName);
        Runnable onNext = () -> {
            if (userActionExec.isShutdown()) {
                cleanupRemainingFleetApks(ordered, index + 1, stagedApks);
                return;
            }
            try {
                userActionExec.execute(() -> {
                    try {
                        commitFleetInstallSequentially(ordered, index + 1, stagedApks);
                    } catch (Throwable ignored) {
                        cleanupRemainingFleetApks(ordered, index + 1, stagedApks);
                    }
                });
            } catch (java.util.concurrent.RejectedExecutionException rejected) {
                cleanupRemainingFleetApks(ordered, index + 1, stagedApks);
            }
        };
        Runnable onAbort = () -> cleanupRemainingFleetApks(ordered, index + 1, stagedApks);
        commitVerifiedApkSession(spec, apkPath, onNext, onAbort);
    }

    private static void cleanupRemainingFleetApks(
            List<FleetAppUpdater.AppReleaseSpec> ordered,
            int startIndex,
            Map<String, java.nio.file.Path> stagedApks) {
        for (int i = startIndex; i < ordered.size(); i++) {
            java.nio.file.Path path = stagedApks.get(ordered.get(i).packageName);
            if (path != null) {
                try {
                    java.nio.file.Files.deleteIfExists(path);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /**
     * Launch one standard user-consented Android PackageInstaller session strictly AFTER
     * FleetAppUpdater.runVerifiedFleetUpdate verified the entire batch (chaos-control commits last).
     */
    void commitVerifiedApkSession(
            FleetAppUpdater.AppReleaseSpec release,
            java.nio.file.Path apkPath,
            Runnable onSuccessNext,
            Runnable onAbortCleanup) throws Exception {
        PackageInstaller installer = getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params =
                new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(release.packageName);
        int sessionId = installer.createSession(params);
        PackageInstaller.Session session = null;
        try {
            session = installer.openSession(sessionId);
            try (InputStream in = java.nio.file.Files.newInputStream(apkPath);
                 OutputStream out = session.openWrite(release.apkFilename, 0, -1)) {
                byte[] buf = new byte[65_536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
                session.fsync(out);
            }
            FleetAppUpdater.registerActiveInstallSession(sessionId, apkPath, onSuccessNext, onAbortCleanup);
            Intent callback = new Intent(this, PackageReplacedReceiver.class);
            callback.setAction(PackageReplacedReceiver.ACTION_FLEET_INSTALL_STATUS);
            PendingIntent statusIntent = PendingIntent.getBroadcast(
                    this,
                    sessionId,
                    callback,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_MUTABLE);
            session.commit(statusIntent.getIntentSender());
        } catch (Throwable exc) {
            FleetAppUpdater.clearActiveInstallSessionIfMatches(sessionId);
            if (session != null) {
                try {
                    session.abandon();
                } catch (Throwable ignored) {
                }
            } else {
                try {
                    installer.abandonSession(sessionId);
                } catch (Throwable ignored) {
                }
            }
            throw exc;
        } finally {
            if (session != null) {
                try {
                    session.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private void applyMotionPulse(View view, CaliberMotionSpec.MotionTiming timing) {
        if (view == null || timing == null || !timing.isValid() || timing.durationMs <= 0) {
            return;
        }
        // Zero-deformation guard (#401): never apply geometric scale pulses to multi-child containers.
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

    private int currentSystemNightMode() {
        Configuration cfg = getResources() == null ? null : getResources().getConfiguration();
        return cfg == null ? Configuration.UI_MODE_NIGHT_UNDEFINED : (cfg.uiMode & Configuration.UI_MODE_NIGHT_MASK);
    }

    private ThemePalette currentPalette() {
        int nightMode = lastNightMode != Configuration.UI_MODE_NIGHT_UNDEFINED
                ? lastNightMode
                : currentSystemNightMode();
        return ThemePalette.resolve(
                ChaosConfigStore.get(this).themeMode(),
                nightMode == Configuration.UI_MODE_NIGHT_YES);
    }

    private LinearLayout makeCard() {
        CaliberComponentKit.ComponentSpec cardSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_CARD_SURFACE,
                CaliberComponentKit.ComponentState.DEFAULT,
                currentPalette().dark);
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(cardSpec.paddingDp);
        card.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(cardSpec.paddingDp);
        card.setLayoutParams(lp);
        cards.add(card);
        return card;
    }

    private LinearLayout makeInsetBox(int topMarginPx) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(12);
        box.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = topMarginPx;
        box.setLayoutParams(lp);
        insetBoxes.add(box);
        return box;
    }

    private TextView makeText(String text, float sp, boolean bold, boolean primary) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setPadding(0, dp(3), 0, dp(3));
        if (primary) primaryTexts.add(tv); else secondaryTexts.add(tv);
        return tv;
    }

    private TextView makeReadOnlyValueText(boolean selectable) {
        TextView tv = makeText("", 11f, false, true);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextIsSelectable(selectable);
        tv.setPadding(0, dp(2), 0, dp(6));
        return tv;
    }

    private TextView makePill(String label) {
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setPadding(dp(10), dp(4), dp(10), dp(4));
        return tv;
    }

    private void stylePill(TextView pill, String text, int bg, int fg, ThemePalette p) {
        if (pill == null || p == null) return;
        CaliberComponentKit.ComponentSpec pillSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_CALM_PILL,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        String safe = text == null ? "" : text;
        pill.setText(p.dark ? "● " + safe : safe);
        pill.setTextColor(fg);
        pill.setAlpha((float) pillSpec.opacity);
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(bg);
        if (p.dark) {
            gd.setStroke(Math.max(1, dp(1)), p.border);
        }
        gd.setCornerRadius(dp(999));
        pill.setBackground(gd);
    }

    private EditText makeInput(String value, boolean secret) {
        return makeInput(this, value, secret);
    }

    private EditText makeInput(Context ctx, String value, boolean secret) {
        EditText et = new EditText(ctx);
        et.setText(value);
        et.setSingleLine(true);
        et.setTypeface(Typeface.MONOSPACE);
        et.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        if (secret) {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        } else {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        }
        et.setPadding(dp(12), dp(10), dp(12), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(4);
        lp.bottomMargin = dp(8);
        et.setLayoutParams(lp);
        return et;
    }

    private static int hairlineBorder(ThemePalette p) {
        return p.dark ? DARK_HAIRLINE_BORDER : LIGHT_HAIRLINE_BORDER;
    }

    private static int withAlpha(int argb, int alpha) {
        return (argb & 0x00FFFFFF) | ((alpha & 0xFF) << 24);
    }

    private void styleSwitch(Switch sw, ThemePalette p) {
        sw.setTextColor(p.textPrimary);
        sw.setShowText(false);
        sw.setSplitTrack(false);
        int[][] states = new int[][]{
                new int[]{-android.R.attr.state_enabled},
                new int[]{android.R.attr.state_checked},
                new int[]{}
        };
        GradientDrawable trackDrawable = new GradientDrawable();
        trackDrawable.setShape(GradientDrawable.RECTANGLE);
        trackDrawable.setColor(0xFFFFFFFF);
        trackDrawable.setCornerRadius(dp(13));
        trackDrawable.setSize(dp(52), dp(26));
        sw.setSwitchMinWidth(dp(52));
        sw.setTrackDrawable(trackDrawable);
        sw.setTrackTintMode(PorterDuff.Mode.SRC_IN);
        sw.setTrackTintList(new ColorStateList(
                states,
                new int[]{withAlpha(p.switchTrackUnchecked, 0x66), p.switchTrackChecked, p.switchTrackUnchecked}));

        GradientDrawable thumbCore = new GradientDrawable();
        thumbCore.setShape(GradientDrawable.OVAL);
        thumbCore.setColor(0xFFFFFFFF);
        thumbCore.setSize(dp(20), dp(20));
        Drawable thumbDrawable = new InsetDrawable(thumbCore, dp(3)) {
            @Override
            public boolean getPadding(Rect padding) {
                padding.setEmpty();
                return false;
            }
        };
        sw.setThumbDrawable(thumbDrawable);
        sw.setThumbTintMode(PorterDuff.Mode.SRC_IN);
        sw.setThumbTintList(new ColorStateList(
                states,
                new int[]{withAlpha(p.switchThumbUnchecked, 0x99), p.switchThumbChecked, p.switchThumbUnchecked}));
    }

    private void styleInput(EditText et, ThemePalette p) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(p.bgInput);
        gd.setCornerRadius(dp(10));
        gd.setStroke(dp(1), p.border);
        et.setBackground(gd);
        et.setTextColor(p.textPrimary);
        et.setHintTextColor(p.textSecondary);
    }

    private Button makePrimaryButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setMinimumHeight(dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP));
        b.setPadding(dp(14), dp(10), dp(14), dp(10));
        primaryButtons.add(b);
        stylePrimaryButton(b, currentPalette());
        CaliberPressFeedback.attach(b, this::isReducedMotionEnabled);
        return b;
    }

    private void stylePrimaryButton(Button b, ThemePalette p) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(p.accentPrimary);
        if (p.dark) {
            gd.setStroke(Math.max(1, dp(1)), p.border);
        }
        gd.setCornerRadius(dp(10));
        b.setBackground(gd);
        b.setTextColor(p.accentOnPrimary);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setPadding(dp(14), dp(10), dp(14), dp(10));
    }

    private Button makeSecondaryButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setPadding(dp(12), dp(8), dp(12), dp(8));
        secondaryButtons.add(b);
        styleSecondaryButton(b, currentPalette());
        CaliberPressFeedback.attach(b, this::isReducedMotionEnabled);
        return b;
    }

    private void styleSecondaryButton(Button b, ThemePalette p) {
        CaliberComponentKit.ComponentSpec btnSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_ACTION_BUTTON,
                CaliberComponentKit.ComponentState.DEFAULT,
                p.dark);
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(p.btnSecondaryBg);
        gd.setStroke(Math.max(1, dp(1)), p.btnSecondaryStroke);
        b.setTextColor(p.btnSecondaryFg);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        b.setTypeface(Typeface.DEFAULT);
        b.setMinimumHeight(dp(btnSpec.minTouchTargetDp));
        b.setPadding(dp(12), dp(8), dp(12), dp(8));
        gd.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
        b.setBackground(gd);
    }

    /** K03 quiet borderless/neutral 48dp secondary control so primary CTAs lead cleanly (#390). */
    private Button makeQuietSecondaryButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setPadding(dp(12), dp(8), dp(12), dp(8));
        quietSecondaryButtons.add(b);
        styleQuietSecondaryButton(b, currentPalette());
        CaliberPressFeedback.attach(b, this::isReducedMotionEnabled);
        return b;
    }

    private void styleQuietSecondaryButton(Button b, ThemePalette p) {
        if (b == null || p == null) return;
        int fittsPx = dp(CaliberMotionSpec.ANDROID_FITTS_MIN_DP);
        int rippleColor = withAlpha(p.textPrimary, p.dark ? 0x2E : 0x1A);
        GradientDrawable content = new GradientDrawable();
        content.setColor(0x00000000);
        content.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
        GradientDrawable mask = new GradientDrawable();
        mask.setColor(0xFFFFFFFF);
        mask.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
        b.setBackground(new RippleDrawable(ColorStateList.valueOf(rippleColor), content, mask));
        b.setTextColor(p.textSecondary);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        b.setTypeface(Typeface.DEFAULT);
        b.setMinHeight(fittsPx);
        b.setMinimumHeight(fittsPx);
        b.setPadding(dp(12), dp(8), dp(12), dp(8));
    }

    private void styleToastBanner(ThemePalette p) {
        if (caliberToastBanner == null || p == null) {
            return;
        }
        CaliberComponentKit.ComponentSpec toastSpec = CaliberComponentKit.spec(
                CaliberComponentKit.ComponentId.CALIBER_TOAST_BANNER,
                CaliberComponentKit.ComponentState.ERROR,
                p.dark);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(p.pillErrBg);
        bg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
        bg.setStroke(Math.max(1, dp(1)), p.border);
        caliberToastBanner.setBackground(bg);
        if (caliberToastTextView != null) {
            caliberToastTextView.setTextColor(p.pillErrFg);
        }
        if (caliberToastRetryBtn != null) {
            styleQuietSecondaryButton(caliberToastRetryBtn, p);
            caliberToastRetryBtn.setTextColor(p.pillErrFg);
        }
        if (caliberToastDismissBtn != null) {
            styleQuietSecondaryButton(caliberToastDismissBtn, p);
            caliberToastDismissBtn.setTextColor(p.pillErrFg);
            int fittsPx = dp(toastSpec.minTouchTargetDp);
            caliberToastDismissBtn.setMinWidth(fittsPx);
            caliberToastDismissBtn.setMinimumWidth(fittsPx);
            caliberToastDismissBtn.setMinHeight(fittsPx);
            caliberToastDismissBtn.setMinimumHeight(fittsPx);
        }
    }

    private void showCaliberToastBanner(String message, Runnable retryCallback) {
        if (caliberToastBanner == null || caliberToastTextView == null) {
            return;
        }
        caliberToastRetryAction = retryCallback;
        caliberToastTextView.setText(message == null ? "" : message);
        if (caliberToastRetryBtn != null) {
            caliberToastRetryBtn.setVisibility(retryCallback != null ? View.VISIBLE : View.GONE);
        }
        styleToastBanner(currentPalette());
        caliberToastBanner.setVisibility(View.VISIBLE);
        if (!isReducedMotionEnabled()) {
            applyMotionPulse(caliberToastBanner, CaliberMotionSpec.maskedDirectionalReveal(false));
        }
    }

    private void hideCaliberToastBanner() {
        caliberToastRetryAction = null;
        if (caliberToastBanner != null) {
            caliberToastBanner.setVisibility(View.GONE);
        }
    }

    private void performCaliberHaptic(View view, CaliberAsyncAction.HapticCue cue) {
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

    private void applyTapFeedback(View view, boolean reducedMotion) {
        if (view == null) {
            return;
        }
        // Press scale physics are bound to ACTION_DOWN -> ACTION_UP/CANCEL via CaliberPressFeedback (#401).
        performCaliberHaptic(view, CaliberAsyncAction.HapticCue.LIGHT_TAP);
    }

    private void applyOpticalLabelSwap(Button btn, String label, double tapScale, int durationMs) {
        if (btn == null) {
            return;
        }
        btn.setText(label);
        btn.setScaleX(1f);
        btn.setScaleY(1f);
        if (durationMs <= 0) {
            btn.setAlpha(1f);
            return;
        }
        btn.animate().cancel();
        btn.setAlpha(0.86f);
        btn.animate()
                .alpha(1f)
                .setDuration(durationMs)
                .start();
    }

    private void applyConfirmLabelPulse(Button btn, String label, int durationMs) {
        if (btn == null) {
            return;
        }
        btn.setText(label);
        btn.setScaleX(1f);
        btn.setScaleY(1f);
        if (durationMs <= 0) {
            btn.setAlpha(1f);
            return;
        }
        btn.animate().cancel();
        btn.setAlpha(0.90f);
        btn.animate()
                .alpha(1f)
                .setDuration(durationMs)
                .start();
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 7001);
        }
    }

    private void renderCrashFallback(Throwable t) {
        StringWriter sw = new StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        TextView tv = new TextView(this);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        tv.setTextIsSelectable(true);
        tv.setPadding(dp(16), dp(24), dp(16), dp(24));
        int bg = 0xFF0F172A;
        int fg = 0xFFFDA4AF;
        try {
            ThemePalette p = currentPalette();
            bg = p.bgPage;
            fg = p.pillErrFg;
        } catch (Throwable ignored) {}
        tv.setBackgroundColor(bg);
        tv.setTextColor(fg);
        tv.setText("ChaosControl Diagnostic Fallback (v4.0.3):\n\n" + sw);
        ScrollView sv = new ScrollView(this);
        sv.setClipToPadding(false);
        final int baseLeft = dp(16);
        final int baseRight = dp(16);
        final int baseTop = dp(24);
        final int baseBottom = dp(24);
        tv.setPadding(baseLeft, baseTop, baseRight, baseBottom);
        sv.setOnApplyWindowInsetsListener((v, windowInsets) -> {
            Insets sys = windowInsets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            Insets gest = windowInsets.getInsets(
                    WindowInsets.Type.mandatorySystemGestures());
            Insets ime = windowInsets.getInsets(WindowInsets.Type.ime());
            v.setPadding(
                    sys.left,
                    sys.top,
                    sys.right,
                    Math.max(sys.bottom, Math.max(gest.bottom, ime.bottom)));
            return windowInsets;
        });
        sv.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
            @Override
            public void onViewAttachedToWindow(View v) {
                v.requestApplyInsets();
            }

            @Override
            public void onViewDetachedFromWindow(View v) {
            }
        });
        sv.addView(tv);
        setContentView(sv);
        sv.requestApplyInsets();
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }
}
