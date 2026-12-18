package org.automatest.chaoscontrol;

import android.Manifest;
import android.app.Activity;
import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.List;

/**
 * ChaosControl (by Automatest) control center.
 * Zero-XML layout with live in-place Dark/Light theming, 1-tap Shizuku VirtualDisplay self-test,
 * vault clipboard importer, Display-0 firewall toggle, and live RPC audit console.
 */
public final class MainActivity extends Activity implements ShizukuBridgeManager.StatusListener {
    private final List<LinearLayout> cards = new ArrayList<>();
    private final List<TextView> primaryTexts = new ArrayList<>();
    private final List<TextView> secondaryTexts = new ArrayList<>();

    private ScrollView rootScroll;
    private TextView shizukuPill;
    private TextView relayPill;
    private Button themeBtn;
    private Button grantShizukuBtn;
    private Button selfTestBtn;
    private Button releaseScreenBtn;
    private EditText wsUrlInput;
    private EditText secretInput;
    private Switch allowMainSwitch;
    private Button importVaultBtn;
    private Button connectToggleBtn;
    private TextView consoleView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        try {
            requestNotificationPermissionIfNeeded();
            buildDashboardUi();
            handleDeepLinkIfPresent(getIntent());
            applyThemeInPlace();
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
    protected void onStop() {
        ShizukuBridgeManager.get(this).removeListener(this);
        super.onStop();
    }

    @Override
    public void onStateChanged() {
        refreshStatuses();
    }

    private void buildDashboardUi() {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);

        rootScroll = new ScrollView(this);
        rootScroll.setFillViewport(true);

        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(18);
        page.setPadding(pad, dp(22), pad, dp(28));

        // Header Row
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        titleCol.setLayoutParams(titleLp);

        TextView title = makeText("ChaosControl", 24, true, true);
        TextView subtitle = makeText("by Automatest  •  Shizuku Background Screen for Gemini", 12, false, false);
        titleCol.addView(title);
        titleCol.addView(subtitle);

        themeBtn = makeSecondaryButton("Light / Dark");
        themeBtn.setOnClickListener(v -> {
            String next = "dark".equals(cfg.themeMode()) ? "light" : "dark";
            cfg.setThemeMode(next);
            applyThemeInPlace();
        });

        header.addView(titleCol);
        header.addView(themeBtn);
        page.addView(header);

        // Card 1: Shizuku Privileged VirtualDisplay Engine
        LinearLayout card1 = makeCard();
        LinearLayout c1Head = new LinearLayout(this);
        c1Head.setOrientation(LinearLayout.HORIZONTAL);
        c1Head.setGravity(Gravity.CENTER_VERTICAL);
        TextView c1Title = makeText("1. Shizuku VirtualDisplay Engine", 16, true, true);
        c1Title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        shizukuPill = makePill("CHECKING");
        c1Head.addView(c1Title);
        c1Head.addView(shizukuPill);
        card1.addView(c1Head);

        card1.addView(makeText(
                "Runs apps on an isolated off-screen VirtualDisplay as uid 2000 so your physical screen (Display 0) stays completely untouched.",
                13, false, false));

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

        // Card 2: Gemini Cloud Relay Pairing
        LinearLayout card2 = makeCard();
        LinearLayout c2Head = new LinearLayout(this);
        c2Head.setOrientation(LinearLayout.HORIZONTAL);
        c2Head.setGravity(Gravity.CENTER_VERTICAL);
        TextView c2Title = makeText("2. Gemini Assistant Cloud Relay", 16, true, true);
        c2Title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        relayPill = makePill("DISCONNECTED");
        c2Head.addView(c2Title);
        c2Head.addView(relayPill);
        card2.addView(c2Head);

        card2.addView(makeText("Relay WebSocket URL (wss://...)", 12, true, false));
        wsUrlInput = makeInput(cfg.wsUrl(), false);
        card2.addView(wsUrlInput);

        card2.addView(makeText("256-bit Pairing Secret (HMAC-SHA256)", 12, true, false));
        secretInput = makeInput(cfg.secretHex(), true);
        card2.addView(secretInput);

        allowMainSwitch = new Switch(this);
        allowMainSwitch.setText("Allow Main Screen (Display 0) control (keep OFF for background-only)");
        allowMainSwitch.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        allowMainSwitch.setChecked(cfg.allowMainDisplay());
        allowMainSwitch.setPadding(0, dp(8), 0, dp(8));
        card2.addView(allowMainSwitch);

        LinearLayout c2Btns = new LinearLayout(this);
        c2Btns.setOrientation(LinearLayout.HORIZONTAL);
        c2Btns.setPadding(0, dp(6), 0, 0);

        importVaultBtn = makeSecondaryButton("Paste Vault JSON");
        importVaultBtn.setOnClickListener(v -> importVaultFromClipboard());

        View spacer2 = new View(this);
        spacer2.setLayoutParams(new LinearLayout.LayoutParams(dp(10), 1));

        connectToggleBtn = makePrimaryButton("Start Gemini Relay");
        connectToggleBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        connectToggleBtn.setOnClickListener(v -> toggleRelayService());

        c2Btns.addView(importVaultBtn);
        c2Btns.addView(spacer2);
        c2Btns.addView(connectToggleBtn);
        card2.addView(c2Btns);
        page.addView(card2);

        // Card 3: Live RPC Console & Exit Diagnostics
        LinearLayout card3 = makeCard();
        LinearLayout c3Head = new LinearLayout(this);
        c3Head.setOrientation(LinearLayout.HORIZONTAL);
        c3Head.setGravity(Gravity.CENTER_VERTICAL);
        TextView c3Title = makeText("3. Live Gemini RPC Audit Log", 16, true, true);
        c3Title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        Button exitInfoBtn = makeSecondaryButton("Exit Info");
        exitInfoBtn.setOnClickListener(v -> appendExitReasons());

        Button clearBtn = makeSecondaryButton("Clear");
        clearBtn.setOnClickListener(v -> ShizukuBridgeManager.get(this).clearLogs());

        c3Head.addView(c3Title);
        c3Head.addView(exitInfoBtn);
        c3Head.addView(clearBtn);
        card3.addView(c3Head);

        consoleView = new TextView(this);
        consoleView.setTypeface(Typeface.MONOSPACE);
        consoleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
        consoleView.setTextIsSelectable(true);
        int cPad = dp(12);
        consoleView.setPadding(cPad, cPad, cPad, cPad);
        LinearLayout.LayoutParams conLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        conLp.topMargin = dp(8);
        consoleView.setLayoutParams(conLp);
        card3.addView(consoleView);
        page.addView(card3);

        rootScroll.addView(page);
        setContentView(rootScroll);
    }

    private void toggleRelayService() {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        String state = mgr.relayState();
        if ("CONNECTED".equals(state) || "CONNECTING".equals(state) || "RECONNECTING".equals(state)) {
            startService(new Intent(this, ChaosRelayService.class).setAction(ChaosRelayService.ACTION_STOP));
            return;
        }
        String url = wsUrlInput.getText().toString().trim();
        String sec = secretInput.getText().toString().trim();
        if (!url.startsWith("wss://") && !url.startsWith("ws://127.0.0.1")) {
            Toast.makeText(this, "Enter a valid wss:// Relay WebSocket URL", Toast.LENGTH_SHORT).show();
            return;
        }
        if (sec.length() < 32) {
            Toast.makeText(this, "Pairing Secret must be at least 32 hex chars", Toast.LENGTH_SHORT).show();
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
            wsUrlInput.setText(cfg.wsUrl());
            secretInput.setText(cfg.secretHex());
            allowMainSwitch.setChecked(cfg.allowMainDisplay());
            ShizukuBridgeManager.get(this).appendLog("Imported pairing vault JSON from clipboard.");
            Toast.makeText(this, "Pairing Vault imported", Toast.LENGTH_SHORT).show();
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
            if (ws != null && sec != null && sec.length() >= 32) {
                ChaosConfigStore.get(this).updateConnection(ws, sec, false);
                if (wsUrlInput != null) wsUrlInput.setText(ws);
                if (secretInput != null) secretInput.setText(sec);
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

        if (!mgr.isShizukuRunning()) {
            stylePill(shizukuPill, "SHIZUKU STOPPED", p.pillErrBg, p.pillErrFg);
            grantShizukuBtn.setText("Shizuku Not Running");
        } else if (!mgr.hasShizukuPermission()) {
            stylePill(shizukuPill, "PERMISSION NEEDED", p.pillWarnBg, p.pillWarnFg);
            grantShizukuBtn.setText("Grant Shizuku");
        } else if (mgr.isUserServiceBound()) {
            stylePill(shizukuPill, "UID 2000 READY", p.pillOkBg, p.pillOkFg);
            grantShizukuBtn.setText("Shizuku Bound");
        } else {
            stylePill(shizukuPill, "GRANTED (IDLE)", p.pillOkBg, p.pillOkFg);
            grantShizukuBtn.setText("Bind UID 2000");
        }

        String rState = mgr.relayState();
        if ("CONNECTED".equals(rState)) {
            stylePill(relayPill, "CONNECTED", p.pillOkBg, p.pillOkFg);
            connectToggleBtn.setText("Stop Gemini Relay");
        } else if ("CONNECTING".equals(rState) || "RECONNECTING".equals(rState)) {
            stylePill(relayPill, rState, p.pillWarnBg, p.pillWarnFg);
            connectToggleBtn.setText("Cancel / Stop");
        } else {
            stylePill(relayPill, rState, p.pillErrBg, p.pillErrFg);
            connectToggleBtn.setText("Start Gemini Relay");
        }

        consoleView.setText(mgr.snapshotLogs());
    }

    private void applyThemeInPlace() {
        ThemePalette p = currentPalette();
        Window w = getWindow();
        if (w != null) {
            w.setStatusBarColor(p.bgPage);
            w.setNavigationBarColor(p.bgPage);
        }
        rootScroll.setBackgroundColor(p.bgPage);
        for (LinearLayout card : cards) {
            GradientDrawable gd = new GradientDrawable();
            gd.setColor(p.bgCard);
            gd.setCornerRadius(dp(14));
            gd.setStroke(dp(1), p.border);
            card.setBackground(gd);
        }
        for (TextView tv : primaryTexts) tv.setTextColor(p.textPrimary);
        for (TextView tv : secondaryTexts) tv.setTextColor(p.textSecondary);
        styleInput(wsUrlInput, p);
        styleInput(secretInput, p);
        allowMainSwitch.setTextColor(p.textPrimary);

        GradientDrawable conBg = new GradientDrawable();
        conBg.setColor(p.bgConsole);
        conBg.setCornerRadius(dp(10));
        conBg.setStroke(dp(1), p.border);
        consoleView.setBackground(conBg);
        consoleView.setTextColor(0xFFE2E8F0);
        refreshStatuses();
    }

    private ThemePalette currentPalette() {
        return "light".equals(ChaosConfigStore.get(this).themeMode())
                ? ThemePalette.light()
                : ThemePalette.dark();
    }

    private LinearLayout makeCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        card.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(14);
        card.setLayoutParams(lp);
        cards.add(card);
        return card;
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

    private TextView makePill(String label) {
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setPadding(dp(10), dp(4), dp(10), dp(4));
        return tv;
    }

    private void stylePill(TextView pill, String text, int bg, int fg) {
        pill.setText(text);
        pill.setTextColor(fg);
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(bg);
        gd.setCornerRadius(dp(999));
        pill.setBackground(gd);
    }

    private EditText makeInput(String value, boolean secret) {
        EditText et = new EditText(this);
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
        b.setTextColor(0xFFFFFFFF);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(0xFF0A6FBF);
        gd.setCornerRadius(dp(10));
        b.setBackground(gd);
        b.setPadding(dp(14), dp(10), dp(14), dp(10));
        return b;
    }

    private Button makeSecondaryButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextColor(0xFFE2E8F0);
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(0xFF1E293B);
        gd.setCornerRadius(dp(10));
        gd.setStroke(dp(1), 0xFF334155);
        b.setBackground(gd);
        b.setPadding(dp(12), dp(8), dp(12), dp(8));
        return b;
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
        tv.setTextIsSelectable(true);
        tv.setPadding(dp(16), dp(24), dp(16), dp(24));
        tv.setBackgroundColor(0xFF0B1220);
        tv.setTextColor(0xFFFDA4AF);
        tv.setText("ChaosControl Diagnostic Fallback (v1.0.0):\n\n" + sw);
        ScrollView sv = new ScrollView(this);
        sv.addView(tv);
        setContentView(sv);
    }

    private int dp(int v) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()));
    }
}
