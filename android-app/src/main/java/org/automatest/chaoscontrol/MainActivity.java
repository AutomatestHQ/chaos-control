package org.automatest.chaoscontrol;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.app.AlertDialog;
import android.app.ApplicationExitInfo;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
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
import android.view.View;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.automatest.chaoscontrol.ui.caliber.CaliberComponentKit;
import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;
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
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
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
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService deviceApiExec = Executors.newSingleThreadExecutor();

    private ScrollView rootScroll;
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
    private Switch keepScreenAwakeSwitch;
    private Switch wakeScreenForSessionSwitch;
    private Button importVaultBtn;
    private Button connectToggleBtn;
    private Button retryNowBtn;

    // Card 3: Fleet Devices & Connections (M:N Mesh + legacy Mobile/Desktop slots)
    private Button refreshDevicesBtn;
    private Button pairDeviceBtn;
    private LinearLayout fleetPeersContainer;
    private TextView fleetConnectionsView;
    private JSONArray liveFleetPeers = new JSONArray();
    private JSONArray liveFleetConnections = new JSONArray();

    private TextView mobileNameView;
    private TextView mobileSubtitleView;
    private TextView mobileStatusPill;
    private Button mobileRenameBtn;
    private Button mobileActionBtn;

    private TextView desktopNameView;
    private TextView desktopSubtitleView;
    private TextView desktopStatusPill;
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
    private TextView consoleView;

    // Card 5: Owner Policy, Pause, Trace & Android Hardening Hints
    private Switch pauseSwitch;
    private boolean updatingPauseUi = false;
    private EditText blockedPkgsInput;
    private TextView batteryWarningView;
    private TextView a11yHintView;
    private TextView traceView;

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
        int nightMode = currentSystemNightMode();
        if (nightMode != lastNightMode) {
            lastNightMode = nightMode;
            if (ThemePalette.MODE_SYSTEM.equals(ChaosConfigStore.get(this).themeMode()) && rootScroll != null) {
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
    }

    @Override
    protected void onPause() {
        uiHandler.removeCallbacks(periodicDevicesPoller);
        super.onPause();
    }

    @Override
    protected void onStop() {
        ShizukuBridgeManager.get(this).removeListener(this);
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        uiHandler.removeCallbacksAndMessages(null);
        deviceApiExec.shutdownNow();
        super.onDestroy();
    }

    @Override
    public void onStateChanged() {
        refreshStatuses();
    }

    private void buildDashboardUi() {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        this.liveMobileNickname = cfg.deviceNickname();

        final int baseLeft = dp(18);
        final int baseRight = dp(18);
        final int baseTop = dp(16);
        final int baseBottom = dp(28);

        rootScroll = new ScrollView(this);
        rootScroll.setFillViewport(true);
        rootScroll.setClipToPadding(false);
        rootScroll.setPadding(baseLeft, baseTop, baseRight, baseBottom);
        rootScroll.setOnApplyWindowInsetsListener((v, windowInsets) -> {
            Insets sysInsets = windowInsets.getInsets(
                    WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            Insets imeInsets = windowInsets.getInsets(WindowInsets.Type.ime());
            int leftPad = baseLeft + sysInsets.left;
            int rightPad = baseRight + sysInsets.right;
            int topPad = Math.max(dp(16), Math.max(baseTop + sysInsets.top, sysInsets.top + dp(16)));
            int bottomPad = baseBottom + Math.max(sysInsets.bottom, imeInsets.bottom);
            v.setPadding(leftPad, topPad, rightPad, bottomPad);
            return windowInsets;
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
        titleCol.setLayoutParams(titleLp);

        TextView title = makeText("Chaos Control", 24, true, true);
        try {
            title.setTypeface(getResources().getFont(R.font.caliber_display_bold));
        } catch (Throwable ignored) {
            // Keep DEFAULT_BOLD fallback if resource font cannot load on host stubs.
        }
        TextView subtitle = makeText("by Automatest  •  Shizuku Background Screen for AI Agents", 11f, false, false);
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
        themeBtn.setOnClickListener(v -> {
            String next = ThemePalette.nextMode(cfg.themeMode());
            cfg.setThemeMode(next);
            applyThemeInPlace();
            applyMotionPulse(themeBtn, CaliberMotionSpec.opticalIconSwap(isReducedMotionEnabled()));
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
        grantShizukuBtn.setOnClickListener(v -> ShizukuBridgeManager.get(this).requestPermissionIfNeeded());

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
        retryNowBtn.setOnClickListener(v -> {
            try {
                Intent retryIntent = new Intent(this, ChaosRelayService.class)
                        .setAction(ChaosRelayService.ACTION_RETRY_NOW);
                startForegroundService(retryIntent);
            } catch (Throwable ignored) {
            }
        });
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
        refreshDevicesBtn = makeSecondaryButton("Refresh");
        refreshDevicesBtn.setOnClickListener(v -> fetchConnectedDevicesAsync(true));
        cdHead.addView(cdTitle);
        cdHead.addView(refreshDevicesBtn);
        cardDevices.addView(cdHead);

        cardDevices.addView(makeText(
                "Manage all paired Android/iOS phones and Linux/macOS/Windows desktops, and live screen mirroring.",
                12.5f, false, false));

        LinearLayout fleetTopActions = new LinearLayout(this);
        fleetTopActions.setOrientation(LinearLayout.HORIZONTAL);
        fleetTopActions.setPadding(0, dp(6), 0, dp(4));

        pairDeviceBtn = makePrimaryButton("Pair Device");
        pairDeviceBtn.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        pairDeviceBtn.setOnClickListener(v -> showPairDeviceDialog());

        fleetTopActions.addView(pairDeviceBtn);
        cardDevices.addView(fleetTopActions);

        fleetPeersContainer = new LinearLayout(this);
        fleetPeersContainer.setOrientation(LinearLayout.VERTICAL);
        cardDevices.addView(fleetPeersContainer);

        fleetConnectionsView = makeText("Active connections: none", 12.5f, false, false);
        fleetConnectionsView.setPadding(0, dp(8), 0, dp(4));
        cardDevices.addView(fleetConnectionsView);

        // Slot 1: Mobile Row ("This Phone (Android)")
        LinearLayout mobileBox = makeInsetBox(dp(8));
        LinearLayout mobTop = new LinearLayout(this);
        mobTop.setOrientation(LinearLayout.HORIZONTAL);
        mobTop.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout mobLabels = new LinearLayout(this);
        mobLabels.setOrientation(LinearLayout.VERTICAL);
        mobLabels.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        mobileNameView = makeText(liveMobileNickname, 14f, true, true);
        mobileSubtitleView = makeText("Android • This Phone", 11f, false, false);
        mobLabels.addView(mobileNameView);
        mobLabels.addView(mobileSubtitleView);

        mobileStatusPill = makePill("OFFLINE");
        mobTop.addView(mobLabels);
        mobTop.addView(mobileStatusPill);
        mobileBox.addView(mobTop);

        LinearLayout mobBtns = new LinearLayout(this);
        mobBtns.setOrientation(LinearLayout.HORIZONTAL);
        mobBtns.setPadding(0, dp(8), 0, 0);

        mobileRenameBtn = makeSecondaryButton("Rename");
        mobileRenameBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        mobileRenameBtn.setOnClickListener(v -> showRenameDeviceDialog("mobile", liveMobileNickname));

        View mobSpacer = new View(this);
        mobSpacer.setLayoutParams(new LinearLayout.LayoutParams(dp(10), 1));

        mobileActionBtn = makeSecondaryButton("Reconnect");
        mobileActionBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        mobileActionBtn.setOnClickListener(v -> onMobileConnectOrDisconnectClicked());

        mobBtns.addView(mobileRenameBtn);
        mobBtns.addView(mobSpacer);
        mobBtns.addView(mobileActionBtn);
        mobileBox.addView(mobBtns);
        cardDevices.addView(mobileBox);

        // Slot 2: Desktop Row ("Paired Computer (Desktop)")
        LinearLayout desktopBox = makeInsetBox(dp(10));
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

        desktopRenameBtn = makeSecondaryButton("Rename");
        desktopRenameBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        desktopRenameBtn.setOnClickListener(v -> showRenameDeviceDialog("desktop", liveDesktopNickname));

        View deskSpacer = new View(this);
        deskSpacer.setLayoutParams(new LinearLayout.LayoutParams(dp(10), 1));

        desktopActionBtn = makeSecondaryButton("Disconnect");
        desktopActionBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        desktopActionBtn.setOnClickListener(v -> onDesktopDisconnectOrReconnectClicked());

        desktopActionsRow.addView(desktopRenameBtn);
        desktopActionsRow.addView(deskSpacer);
        desktopActionsRow.addView(desktopActionBtn);
        desktopBox.addView(desktopActionsRow);
        cardDevices.addView(desktopBox);
        page.addView(cardDevices);

        // Card 4: Live RPC Console & Exit Diagnostics
        LinearLayout card4 = makeCard();
        LinearLayout c4Head = new LinearLayout(this);
        c4Head.setOrientation(LinearLayout.HORIZONTAL);
        c4Head.setGravity(Gravity.CENTER_VERTICAL);
        TextView c4Title = makeText("4. Live Agent RPC Audit Log", 14f, true, true);
        c4Title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        Button exitInfoBtn = makeSecondaryButton("Exit Info");
        exitInfoBtn.setOnClickListener(v -> appendExitReasons());

        View logSpacer = new View(this);
        logSpacer.setLayoutParams(new LinearLayout.LayoutParams(dp(6), 1));

        Button clearBtn = makeSecondaryButton("Clear");
        clearBtn.setOnClickListener(v -> ShizukuBridgeManager.get(this).clearLogs());

        c4Head.addView(c4Title);
        c4Head.addView(exitInfoBtn);
        c4Head.addView(logSpacer);
        c4Head.addView(clearBtn);
        card4.addView(c4Head);

        consoleView = new TextView(this);
        consoleView.setTypeface(Typeface.MONOSPACE);
        consoleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        consoleView.setFontFeatureSettings(CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO);
        consoleView.setTextIsSelectable(true);
        int cPad = dp(12);
        consoleView.setPadding(cPad, cPad, cPad, cPad);
        LinearLayout.LayoutParams conLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        conLp.topMargin = dp(8);
        consoleView.setLayoutParams(conLp);
        card4.addView(consoleView);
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

        Button batteryBtn = makeSecondaryButton("Battery Optimization Settings");
        batteryBtn.setOnClickListener(v -> {
            try {
                startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            } catch (Throwable t) {
                Toast.makeText(this, "Cannot open battery settings", Toast.LENGTH_SHORT).show();
            }
        });
        cardPolicy.addView(batteryBtn);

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
        page.addView(cardPolicy);

        rootScroll.addView(page);
        setContentView(rootScroll);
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
        if (!hasTransport || !ChaosConfigStore.isValidRelaySecretHex(secret)) {
            hasServerSnapshot = false;
            renderConnectedDevicesUi();
            return;
        }
        deviceApiExec.execute(() -> {
            try {
                JSONObject resp = executeRelayRestCall("GET", "/devices", null);
                int status = resp.optInt("_http_status", 0);
                if (status == 200 && resp.optBoolean("ok", false)) {
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        applyDevicesSnapshotFromJson(resp);
                    });
                } else if (userInitiated) {
                    final String err = resp.optString("error", "HTTP " + status);
                    runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        renderConnectedDevicesUi();
                        Toast.makeText(this, "Devices refresh unavailable (" + err + ")", Toast.LENGTH_SHORT).show();
                    });
                }
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    hasServerSnapshot = false;
                    renderConnectedDevicesUi();
                    if (userInitiated) {
                        Toast.makeText(this, "Offline - showing local phone status", Toast.LENGTH_SHORT).show();
                    }
                });
            }
        });
    }

    private boolean isSelfMobileSnapshotEntry(JSONObject entry, ChaosConfigStore cfg) {
        if (entry == null || cfg == null) return false;
        String mySubslot = cfg.subslotDeviceId().trim();
        String mySpki = cfg.deviceSpkiSha256().trim().toLowerCase(Locale.ROOT);
        String myNick = cfg.deviceNickname().trim().toLowerCase(Locale.ROOT);

        String entrySubslot = entry.optString("subslot_device_id", "").trim();
        String entryDevId = entry.optString("device_id", "").trim();
        String entrySpki = entry.optString("device_spki_sha256", "").trim().toLowerCase(Locale.ROOT);
        String entryNick = entry.optString("nickname", "").trim().toLowerCase(Locale.ROOT);

        if (!mySubslot.isEmpty() && (!entrySubslot.isEmpty() || !entryDevId.isEmpty())) {
            if (mySubslot.equals(entrySubslot) || mySubslot.equals(entryDevId)) {
                return true;
            }
            return false;
        }
        if (!mySpki.isEmpty() && !entrySpki.isEmpty()) {
            return mySpki.equals(entrySpki);
        }
        if (!entryNick.isEmpty() && !myNick.isEmpty()) {
            return myNick.equals(entryNick);
        }
        return false;
    }

    private void addNamedDevicesIntoPeers(
            Object rawNamed,
            JSONArray outPeers,
            java.util.Set<String> seenKeys
    ) {
        if (rawNamed instanceof JSONArray) {
            JSONArray namedArr = (JSONArray) rawNamed;
            for (int i = 0; i < namedArr.length(); i++) {
                JSONObject nd = namedArr.optJSONObject(i);
                appendPeerEntryIfNew(nd, "", outPeers, seenKeys);
            }
        } else if (rawNamed instanceof JSONObject) {
            JSONObject namedMap = (JSONObject) rawNamed;
            java.util.Iterator<String> keys = namedMap.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                JSONObject nd = namedMap.optJSONObject(key);
                appendPeerEntryIfNew(nd, key, outPeers, seenKeys);
            }
        }
    }

    private void appendPeerEntryIfNew(
            JSONObject d,
            String fallbackNick,
            JSONArray outPeers,
            java.util.Set<String> seenKeys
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
        String dedupKey = devId.isEmpty() ? (slot + ":" + nick.toLowerCase(Locale.ROOT)) : devId;
        if (!seenKeys.add(dedupKey)) return;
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
            outPeers.put(peer);
        } catch (Exception ignored) {
        }
    }

    private void applyDevicesSnapshotFromJson(JSONObject resp) {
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

        JSONArray mergedPeers = new JSONArray();
        java.util.Set<String> seenKeys = new java.util.LinkedHashSet<>();
        if (fPeers != null) {
            for (int i = 0; i < fPeers.length(); i++) {
                appendPeerEntryIfNew(fPeers.optJSONObject(i), "", mergedPeers, seenKeys);
            }
        }
        addNamedDevicesIntoPeers(rawNamed, mergedPeers, seenKeys);
        if (arr != null) {
            for (int i = 0; i < arr.length(); i++) {
                appendPeerEntryIfNew(arr.optJSONObject(i), "", mergedPeers, seenKeys);
            }
        }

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
                    if (!nick.isEmpty()) {
                        liveMobileNickname = nick;
                        cfg.setDeviceNickname(nick);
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
                && soleMobile.optString("subslot_device_id", "").trim().isEmpty()
                && soleMobile.optString("device_spki_sha256", "").trim().isEmpty()) {
            String nick = soleMobile.optString("nickname", "").trim();
            if (!nick.isEmpty()) {
                liveMobileNickname = nick;
                cfg.setDeviceNickname(nick);
            }
            liveMobileOnline = soleMobile.optBoolean("online", false);
            liveMobileDisconnectedByUser = soleMobile.optBoolean("disconnected_by_user", false);
        } else if (!sawSelfMobile && mobileCount > 1) {
            // Multiple mobiles present and none matched local identity: keep local nickname intact.
            liveMobileNickname = cfg.deviceNickname();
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
        renderConnectedDevicesUi();
    }

    private static String formatPlatformLabel(String raw) {
        if (raw == null) return "Desktop";
        String low = raw.trim().toLowerCase(Locale.ROOT);
        if ("linux".equals(low)) return "Linux";
        if ("windows".equals(low)) return "Windows";
        if ("macos".equals(low) || "darwin".equals(low)) return "macOS";
        if ("android".equals(low)) return "Android";
        if ("ios".equals(low)) return "iOS";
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
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);

        String localState = mgr.relayState();
        boolean localConnected = "CONNECTED".equals(localState);
        boolean localActiveOrConnecting = localConnected
                || "CONNECTING".equals(localState)
                || "RECONNECTING".equals(localState);

        String shownMobNick = (liveMobileNickname == null || liveMobileNickname.isEmpty())
                ? cfg.deviceNickname()
                : liveMobileNickname;
        boolean mobOnline = localConnected || (hasServerSnapshot && liveMobileOnline && !liveMobileDisconnectedByUser);

        mobileNameView.setText(shownMobNick);
        mobileSubtitleView.setText(liveMobileDisconnectedByUser && !localActiveOrConnecting
                ? "Android • This Phone • Disconnected"
                : "Android • This Phone");
        if (mobOnline) {
            stylePill(mobileStatusPill, "ONLINE", p.pillOkBg, p.pillOkFg, p);
            mobileActionBtn.setText("Disconnect");
        } else {
            stylePill(mobileStatusPill, "OFFLINE", p.pillErrBg, p.pillErrFg, p);
            mobileActionBtn.setText(localActiveOrConnecting ? "Disconnect" : "Reconnect");
        }

        if (liveDesktopPaired && !liveDesktopNickname.isEmpty()) {
            desktopNameView.setText(liveDesktopNickname);
            long refClock = liveServerTimeMs > 0L ? liveServerTimeMs : System.currentTimeMillis();
            String platLabel = formatPlatformLabel(liveDesktopPlatform);
            String seenLabel = formatRelativeLastSeen(
                    liveDesktopLastSeenMs, refClock, liveDesktopOnline, liveDesktopDisconnectedByUser);
            desktopSubtitleView.setText(platLabel + " • " + seenLabel);
            if (liveDesktopOnline && !liveDesktopDisconnectedByUser) {
                stylePill(desktopStatusPill, "ONLINE", p.pillOkBg, p.pillOkFg, p);
            } else {
                stylePill(desktopStatusPill, "OFFLINE", p.pillErrBg, p.pillErrFg, p);
            }
            desktopActionsRow.setVisibility(View.VISIBLE);
            desktopActionBtn.setText(liveDesktopDisconnectedByUser ? "Allow Reconnect" : "Disconnect");
        } else {
            desktopNameView.setText("No computer connected yet");
            desktopSubtitleView.setText("Run ./chaos-control enroll-desktop --nickname desktop");
            stylePill(desktopStatusPill, "OFFLINE", p.pillErrBg, p.pillErrFg, p);
            desktopActionsRow.setVisibility(View.GONE);
        }
        renderDynamicFleetPanel(p);
        refreshAdvancedSyncedFields(cfg);
    }

    private void renderDynamicFleetPanel(ThemePalette p) {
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
        StringBuilder sigBuilder = new StringBuilder();
        for (int i = 0; i < liveFleetPeers.length(); i++) {
            JSONObject pObj = liveFleetPeers.optJSONObject(i);
            if (pObj == null) continue;
            if (sigBuilder.length() > 0) sigBuilder.append('|');
            sigBuilder.append(pObj.optString("device_id", "")).append(':').append(pObj.optString("slot", ""));
        }
        final String fleetSig = sigBuilder.toString();
        final boolean fleetMembershipChanged = !fleetSig.equals(lastRenderedFleetSignature);
        lastRenderedFleetSignature = fleetSig;
        for (int i = 0; i < liveFleetPeers.length(); i++) {
            JSONObject peer = liveFleetPeers.optJSONObject(i);
            if (peer == null) continue;
            final String devId = peer.optString("device_id", "");
            final String nick = peer.optString("nickname", devId.isEmpty() ? "peer" : devId);
            final String plat = peer.optString("platform", "linux");
            final String slot = peer.optString("slot", "desktop");
            final String transport = peer.optString("transport", "relay_wss_e2ee");
            final boolean online = peer.optBoolean("online", false);
            final boolean disc = peer.optBoolean("disconnected_by_user", false);

            LinearLayout box = new LinearLayout(this);
            box.setOrientation(LinearLayout.VERTICAL);
            int pad = dp(10);
            box.setPadding(pad, pad, pad, pad);
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            blp.topMargin = dp(8);
            box.setLayoutParams(blp);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(peerCardSpec.bgArgb);
            bg.setCornerRadius(dp(CaliberMotionSpec.concentricOuterRadiusDp(4, 6)));
            bg.setStroke(dp(1), hairlineBorder(p));
            box.setBackground(bg);

            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            top.setGravity(Gravity.CENTER_VERTICAL);

            TextView nameTv = new TextView(this);
            nameTv.setText(nick + "  [" + formatPlatformLabel(plat) + "]");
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
            stylePill(trPill, trBadge, p.pillWarnBg, p.pillWarnFg, p);

            TextView stPill = makePill(online && !disc ? "ONLINE" : "OFFLINE");
            stylePill(stPill, online && !disc ? "ONLINE" : "OFFLINE",
                    online && !disc ? p.pillOkBg : p.pillErrBg,
                    online && !disc ? p.pillOkFg : p.pillErrFg, p);

            top.addView(nameTv);
            top.addView(trPill);
            top.addView(stPill);
            box.addView(top);

            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setPadding(0, dp(6), 0, 0);

            Button mirrorBtn = new Button(this);
            mirrorBtn.setText("Mirror & Control");
            mirrorBtn.setAllCaps(false);
            mirrorBtn.setMinimumHeight(fittsMinPx);
            styleSecondaryButton(mirrorBtn, p);
            mirrorBtn.setLayoutParams(new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
            mirrorBtn.setOnClickListener(v -> {
                applyMotionPulse(mirrorBtn, CaliberMotionSpec.confirmPulse(isReducedMotionEnabled()));
                launchLiveScreenMirror(devId, nick, plat, transport);
            });

            actions.addView(mirrorBtn);
            box.addView(actions);

            LinearLayout mgmt = new LinearLayout(this);
            mgmt.setOrientation(LinearLayout.HORIZONTAL);
            mgmt.setPadding(0, dp(6), 0, 0);

            Button renBtn = new Button(this);
            renBtn.setText("Rename");
            renBtn.setAllCaps(false);
            renBtn.setMinimumHeight(fittsMinPx);
            styleSecondaryButton(renBtn, p);
            renBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            renBtn.setOnClickListener(v -> showRenameDeviceDialog(devId, slot, nick));

            Button discBtn = new Button(this);
            discBtn.setText(disc ? "Reconnect" : "Disconnect");
            discBtn.setAllCaps(false);
            discBtn.setMinimumHeight(fittsMinPx);
            styleSecondaryButton(discBtn, p);
            discBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
            discBtn.setOnClickListener(v -> togglePeerConnectionAsync(devId, slot, disc ? "reconnect" : "disconnect"));

            mgmt.addView(renBtn);
            mgmt.addView(discBtn);
            box.addView(mgmt);

            if (animMs > 0 && fleetMembershipChanged) {
                applyMotionPulse(box, CaliberMotionSpec.resolveTiming(
                        CaliberMotionSpec.MotionContext.PANEL_REVEAL, reduced));
            }
            fleetPeersContainer.addView(box);
        }

        if (liveFleetConnections.length() == 0) {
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
        applyMotionPulse(fleetPeersContainer, CaliberMotionSpec.sharedElementMorph(isReducedMotionEnabled()));
        Intent i = new Intent(this, LiveScreenMirrorActivity.class);
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TARGET_DEVICE_ID, deviceId);
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TARGET_NICKNAME, nickname);
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TARGET_PLATFORM, platform);
        String normTransport = transport == null ? "" : transport.toLowerCase(Locale.ROOT);
        String extraTransport = normTransport.contains("tunnel")
                ? "TUNNEL"
                : (normTransport.contains("wss") ? "WSS" : "LAN");
        i.putExtra(LiveScreenMirrorActivity.EXTRA_TRANSPORT, extraTransport);
        startActivity(i);
    }

    private void togglePeerConnectionAsync(final String deviceId, final String slot, final String action) {
        deviceApiExec.execute(() -> {
            try {
                JSONObject req = new JSONObject().put("action", action);
                if (deviceId != null && !deviceId.isEmpty() && !deviceId.startsWith("slot:")) {
                    req.put("device_id", deviceId);
                } else {
                    req.put("slot", slot);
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
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) {
                            Toast.makeText(this, err, Toast.LENGTH_LONG).show();
                        }
                    });
                }
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        Toast.makeText(this, "Peer " + action + " failed: " + t.getMessage(), Toast.LENGTH_SHORT).show();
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
                    deviceApiExec.execute(() -> {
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
                                    if (!isFinishing() && !isDestroyed()) {
                                        applyDevicesSnapshotFromJson(resp);
                                        Toast.makeText(this, "Paired " + nick, Toast.LENGTH_SHORT).show();
                                    }
                                });
                            } else {
                                final String err = resp.optString("error", "Pair rejected (HTTP " + code + ")");
                                runOnUiThread(() -> {
                                    if (!isFinishing() && !isDestroyed()) {
                                        Toast.makeText(this, err, Toast.LENGTH_LONG).show();
                                    }
                                });
                            }
                        } catch (Throwable t) {
                            runOnUiThread(() -> {
                                if (!isFinishing() && !isDestroyed()) {
                                    Toast.makeText(this, "Pair failed: " + t.getMessage(), Toast.LENGTH_SHORT).show();
                                }
                            });
                        }
                    });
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

        String titleLabel = "mobile".equals(slot) ? "Rename This Phone" : "Rename Paired Computer";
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
                    performDeviceRenameAsync(deviceId, slot, candidate);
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
        String cleanId = deviceId.trim();
        String mySubslot = cfg.subslotDeviceId().trim();
        String myNick = cfg.deviceNickname().trim().toLowerCase(Locale.ROOT);
        if (!mySubslot.isEmpty()) {
            return cleanId.equals(mySubslot) || cleanId.equals("slot:mobile:" + myNick);
        }
        if (cleanId.startsWith("slot:mobile:")) {
            return cleanId.substring("slot:mobile:".length()).trim().toLowerCase(Locale.ROOT).equals(myNick);
        }
        return cleanId.equals(myNick);
    }

    private void performDeviceRenameAsync(final String deviceId, final String slot, final String newNickname) {
        final ChaosConfigStore cfg = ChaosConfigStore.get(this);
        final boolean isSelfMobile = "mobile".equals(slot) && isSelfMobileDeviceId(deviceId, cfg);
        deviceApiExec.execute(() -> {
            try {
                JSONObject req = new JSONObject()
                        .put("slot", slot)
                        .put("new_nickname", newNickname);
                if (deviceId != null && !deviceId.isEmpty() && !deviceId.startsWith("slot:")) {
                    req.put("device_id", deviceId);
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
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        String rState = mgr.relayState();
        boolean active = "CONNECTED".equals(rState)
                || "CONNECTING".equals(rState)
                || "RECONNECTING".equals(rState)
                || (hasServerSnapshot && liveMobileOnline && !liveMobileDisconnectedByUser);

        final String nick = (liveMobileNickname == null || liveMobileNickname.isEmpty())
                ? ChaosConfigStore.get(this).deviceNickname()
                : liveMobileNickname;

        if (active) {
            liveMobileOnline = false;
            liveMobileDisconnectedByUser = true;
            startService(new Intent(this, ChaosRelayService.class).setAction(ChaosRelayService.ACTION_STOP));
            ShizukuBridgeManager.get(this).appendLog("Disconnected mobile device '" + nick + "'.");
            renderConnectedDevicesUi();
            deviceApiExec.execute(() -> {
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
        } else {
            liveMobileDisconnectedByUser = false;
            deviceApiExec.execute(() -> {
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
        deviceApiExec.execute(() -> {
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

    private void toggleRelayService() {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        String state = mgr.relayState();
        if ("CONNECTED".equals(state)
                || "CONNECTING".equals(state)
                || "RECONNECTING".equals(state)
                || "NO_NETWORK".equals(state)) {
            startService(new Intent(this, ChaosRelayService.class).setAction(ChaosRelayService.ACTION_STOP));
            uiHandler.postDelayed(() -> fetchConnectedDevicesAsync(false), 800L);
            return;
        }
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
            }
        }, "chaoscontrol-selftest").start();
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
            allowMainSwitch.setChecked(cfg.allowMainDisplay());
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
                if (allowMainSwitch != null) allowMainSwitch.setChecked(false);
                refreshAdvancedSyncedFields(cfg);
                ShizukuBridgeManager.get(this).appendLog("Paired via chaoscontrol:// deep link.");
            }
        }
    }

    private void appendExitReasons() {
        try {
            ActivityManager am = getSystemService(ActivityManager.class);
            if (am == null) return;
            List<ApplicationExitInfo> list = am.getHistoricalProcessExitReasons(getPackageName(), 0, 3);
            if (list.isEmpty()) {
                ShizukuBridgeManager.get(this).appendLog("ExitInfo: No historical abnormal exits recorded.");
                return;
            }
            for (ApplicationExitInfo info : list) {
                ShizukuBridgeManager.get(this).appendLog(
                        "ExitInfo: reason=" + info.getReason() + " status=" + info.getStatus()
                                + " desc=" + info.getDescription());
            }
        } catch (Throwable t) {
            ShizukuBridgeManager.get(this).appendLog("ExitInfo error: " + t.getMessage());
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

        String rState = mgr.relayState();
        if ("CONNECTED".equals(rState)) {
            stylePill(relayPill, "CONNECTED", p.pillOkBg, p.pillOkFg, p);
            connectToggleBtn.setText("Stop Agent Relay");
            styleSecondaryButton(connectToggleBtn, p);
        } else if ("CONNECTING".equals(rState) || "RECONNECTING".equals(rState) || "NO_NETWORK".equals(rState)) {
            stylePill(relayPill, rState, p.pillWarnBg, p.pillWarnFg, p);
            connectToggleBtn.setText("Cancel / Stop");
            styleSecondaryButton(connectToggleBtn, p);
        } else {
            stylePill(relayPill, rState, p.pillErrBg, p.pillErrFg, p);
            connectToggleBtn.setText("Start Agent Relay");
            stylePrimaryButton(connectToggleBtn, p);
        }
        if (retryNowBtn != null) {
            boolean showRetry = "RECONNECTING".equals(rState) || "NO_NETWORK".equals(rState);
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
        consoleView.setText(mgr.snapshotLogs());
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
            batteryWarningView.setText(ignoring
                    ? "Battery optimization: Unrestricted (OK)"
                    : "OEM battery warning: Battery optimization is active; background relay may be killed unless set to Unrestricted.");
        }
        if (traceView != null) {
            traceView.setText(formatCommandTrace(mgr.commandTrace().snapshot()));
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
        consoleView.setBackground(conBg);
        consoleView.setTextColor(p.consoleFg);
        consoleView.setFontFeatureSettings(metricSpec.fontFeatureSettings);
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

    private void applyMotionPulse(View view, CaliberMotionSpec.MotionTiming timing) {
        if (view == null || timing == null || !timing.isValid() || timing.durationMs <= 0) {
            return;
        }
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
        sv.addView(tv);
        setContentView(sv);
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }
}
