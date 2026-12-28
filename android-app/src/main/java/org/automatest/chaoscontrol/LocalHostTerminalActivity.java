package org.automatest.chaoscontrol;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Local Host Android Terminal (#309).
 * Prefers `chaosterm://local` when ChaosTerminal is installed, with a built-in local host shell
 * fallback executing via Shizuku UID-2000 (when bound) or `/system/bin/sh` in Caliber v2.0 DayNight theme.
 */
public final class LocalHostTerminalActivity extends Activity {
    static final String CHAOSTERM_LOCAL_URI = "chaosterm://local";
    private static final int MAX_OUTPUT_CHARS = 32_768;
    private static final long COMMAND_TIMEOUT_SECONDS = 15L;

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService shellExec = Executors.newSingleThreadExecutor();
    private final StringBuilder transcript = new StringBuilder();
    private volatile Process activeProcess = null;

    private LinearLayout rootLayout;
    private TextView titleView;
    private TextView modePill;
    private TextView outputView;
    private ScrollView outputScroll;
    private EditText commandInput;
    private Button runBtn;
    private Button openChaosTermBtn;
    private Button clearBtn;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        buildUi();
        applyTheme();
        appendLine("ChaosControl Local Host Terminal ready.");
        appendLine("Mode: " + (ShizukuBridgeManager.get(this).isUserServiceBound()
                ? "Shizuku UID-2000 shell"
                : "Local sandbox /system/bin/sh"));
    }

    @Override
    protected void onDestroy() {
        Process p = activeProcess;
        if (p != null) {
            try {
                p.destroyForcibly();
            } catch (Throwable ignored) {
            }
            activeProcess = null;
        }
        shellExec.shutdownNow();
        super.onDestroy();
    }

    static boolean tryLaunchChaosTermLocal(Activity host) {
        try {
            Intent viewIntent = new Intent(Intent.ACTION_VIEW, Uri.parse(CHAOSTERM_LOCAL_URI));
            viewIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            PackageManager pm = host.getPackageManager();
            if (pm != null && viewIntent.resolveActivity(pm) != null) {
                host.startActivity(viewIntent);
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private void buildUi() {
        final int pad = dp(14);
        rootLayout = new LinearLayout(this);
        rootLayout.setOrientation(LinearLayout.VERTICAL);
        rootLayout.setPadding(pad, pad, pad, pad);
        rootLayout.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets sys = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            Insets ime = insets.getInsets(WindowInsets.Type.ime());
            v.setPadding(pad + sys.left, pad + sys.top, pad + sys.right, pad + Math.max(sys.bottom, ime.bottom));
            return insets;
        });

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        titleView = new TextView(this);
        titleView.setText("Local Host Terminal");
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f);
        titleView.setTypeface(Typeface.DEFAULT_BOLD);
        titleView.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        modePill = new TextView(this);
        modePill.setText(ShizukuBridgeManager.get(this).isUserServiceBound() ? "UID 2000" : "/system/bin/sh");
        modePill.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        modePill.setTypeface(Typeface.DEFAULT_BOLD);
        modePill.setPadding(dp(10), dp(4), dp(10), dp(4));

        header.addView(titleView);
        header.addView(modePill);
        rootLayout.addView(header);

        LinearLayout topBtns = new LinearLayout(this);
        topBtns.setOrientation(LinearLayout.HORIZONTAL);
        topBtns.setPadding(0, dp(8), 0, dp(8));

        openChaosTermBtn = new Button(this);
        openChaosTermBtn.setText("Open chaosterm://local");
        openChaosTermBtn.setAllCaps(false);
        openChaosTermBtn.setTypeface(Typeface.DEFAULT_BOLD);
        openChaosTermBtn.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        openChaosTermBtn.setOnClickListener(v -> {
            if (!tryLaunchChaosTermLocal(this)) {
                Toast.makeText(this, "ChaosTerminal not installed — using built-in local shell", Toast.LENGTH_SHORT).show();
            }
        });

        clearBtn = new Button(this);
        clearBtn.setText("Clear");
        clearBtn.setAllCaps(false);
        clearBtn.setOnClickListener(v -> {
            transcript.setLength(0);
            outputView.setText("");
        });

        topBtns.addView(openChaosTermBtn);
        topBtns.addView(clearBtn);
        rootLayout.addView(topBtns);

        outputScroll = new ScrollView(this);
        outputScroll.setFillViewport(true);
        LinearLayout.LayoutParams osLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        outputScroll.setLayoutParams(osLp);

        outputView = new TextView(this);
        outputView.setTypeface(Typeface.MONOSPACE);
        outputView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        outputView.setTextIsSelectable(true);
        int cPad = dp(10);
        outputView.setPadding(cPad, cPad, cPad, cPad);
        outputScroll.addView(outputView);
        rootLayout.addView(outputScroll);

        LinearLayout inputRow = new LinearLayout(this);
        inputRow.setOrientation(LinearLayout.HORIZONTAL);
        inputRow.setGravity(Gravity.CENTER_VERTICAL);
        inputRow.setPadding(0, dp(8), 0, 0);

        commandInput = new EditText(this);
        commandInput.setSingleLine(true);
        commandInput.setTypeface(Typeface.MONOSPACE);
        commandInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        commandInput.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        commandInput.setHint("Enter shell command (e.g. id, uname -a)");
        commandInput.setPadding(dp(10), dp(10), dp(10), dp(10));
        commandInput.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        runBtn = new Button(this);
        runBtn.setText("Run");
        runBtn.setAllCaps(false);
        runBtn.setTypeface(Typeface.DEFAULT_BOLD);
        runBtn.setOnClickListener(v -> executeInputCommand());

        inputRow.addView(commandInput);
        inputRow.addView(runBtn);
        rootLayout.addView(inputRow);

        setContentView(rootLayout);
        rootLayout.requestApplyInsets();
    }

    private void executeInputCommand() {
        String cmd = commandInput.getText() == null ? "" : commandInput.getText().toString().trim();
        if (cmd.isEmpty()) return;
        commandInput.setText("");
        appendLine("$ " + cmd);
        shellExec.execute(() -> {
            String result = runLocalCommand(cmd);
            uiHandler.post(() -> {
                if (isFinishing() || isDestroyed()) return;
                appendLine(result);
            });
        });
    }

    private String runLocalCommand(String cmd) {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        if (mgr.isUserServiceBound()) {
            try {
                JSONObject res = mgr.executeRpc(new JSONObject()
                        .put("cmd", "internal.local_shell")
                        .put("local_host_origin", true)
                        .put("command", cmd));
                if (res != null) {
                    if (res.has("output")) {
                        return res.optString("output", "").trim()
                                + "\n[uid=2000 exit=" + res.optInt("exit_code", -1) + "]";
                    }
                    String errMsg = res.optString("error", res.optString("error_code", "Shizuku local_shell error"));
                    return "[uid=2000 error] " + errMsg;
                }
            } catch (Throwable t) {
                return "[uid=2000 error] " + t.getMessage();
            }
        }
        Process proc = null;
        try {
            proc = new ProcessBuilder("/system/bin/sh", "-c", cmd)
                    .redirectErrorStream(true)
                    .start();
            activeProcess = proc;
            StringBuilder sb = new StringBuilder();
            boolean truncated = false;
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (sb.length() >= MAX_OUTPUT_CHARS) {
                        truncated = true;
                        break;
                    }
                    if (sb.length() > 0) sb.append('\n');
                    sb.append(line);
                }
            }
            if (truncated) {
                proc.destroyForcibly();
                proc.waitFor(2L, TimeUnit.SECONDS);
                return sb.toString() + "\n[sh output capped at " + MAX_OUTPUT_CHARS + " chars; process terminated]";
            }
            boolean finished = proc.waitFor(COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished) {
                proc.destroyForcibly();
                proc.waitFor(2L, TimeUnit.SECONDS);
                return sb.toString() + "\n[sh timeout after " + COMMAND_TIMEOUT_SECONDS + "s; process terminated]";
            }
            return sb.toString() + "\n[sh exit=" + proc.exitValue() + "]";
        } catch (Throwable t) {
            if (proc != null) {
                try {
                    proc.destroyForcibly();
                } catch (Throwable ignored) {
                }
            }
            return "[error] " + t.getMessage();
        } finally {
            activeProcess = null;
        }
    }

    private void appendLine(String line) {
        if (transcript.length() > 0) transcript.append('\n');
        transcript.append(line);
        if (transcript.length() > MAX_OUTPUT_CHARS) {
            transcript.delete(0, transcript.length() - MAX_OUTPUT_CHARS);
        }
        outputView.setText(transcript.toString());
        outputScroll.post(() -> outputScroll.fullScroll(ScrollView.FOCUS_DOWN));
    }

    private ThemePalette currentPalette() {
        Configuration cfg = getResources() == null ? null : getResources().getConfiguration();
        boolean sysDark = cfg != null && (cfg.uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        return ThemePalette.resolve(ChaosConfigStore.get(this).themeMode(), sysDark);
    }

    private void applyTheme() {
        ThemePalette p = currentPalette();
        rootLayout.setBackgroundColor(p.bgPage);
        titleView.setTextColor(p.textPrimary);

        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setColor(p.pillOkBg);
        pillBg.setCornerRadius(dp(999));
        modePill.setBackground(pillBg);
        modePill.setTextColor(p.pillOkFg);

        GradientDrawable conBg = new GradientDrawable();
        conBg.setColor(p.bgConsole);
        conBg.setCornerRadius(dp(10));
        conBg.setStroke(dp(1), p.border);
        outputScroll.setBackground(conBg);
        outputView.setTextColor(p.consoleFg);

        GradientDrawable inpBg = new GradientDrawable();
        inpBg.setColor(p.bgInput);
        inpBg.setCornerRadius(dp(10));
        inpBg.setStroke(dp(1), p.border);
        commandInput.setBackground(inpBg);
        commandInput.setTextColor(p.textPrimary);
        commandInput.setHintTextColor(p.textSecondary);

        GradientDrawable primBg = new GradientDrawable();
        primBg.setColor(p.accentPrimary);
        primBg.setCornerRadius(dp(10));
        if (p.dark) {
            primBg.setStroke(Math.max(1, dp(1)), p.border);
        }
        runBtn.setBackground(primBg);
        runBtn.setTextColor(p.accentOnPrimary);

        GradientDrawable secBg = new GradientDrawable();
        secBg.setColor(p.btnSecondaryBg);
        secBg.setCornerRadius(dp(10));
        secBg.setStroke(dp(1), p.btnSecondaryStroke);
        openChaosTermBtn.setBackground(secBg);
        openChaosTermBtn.setTextColor(p.btnSecondaryFg);

        GradientDrawable clrBg = new GradientDrawable();
        clrBg.setColor(p.btnSecondaryBg);
        clrBg.setCornerRadius(dp(10));
        clrBg.setStroke(dp(1), p.btnSecondaryStroke);
        clearBtn.setBackground(clrBg);
        clearBtn.setTextColor(p.btnSecondaryFg);
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
