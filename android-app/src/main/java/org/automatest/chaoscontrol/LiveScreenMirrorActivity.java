package org.automatest.chaoscontrol;

import android.app.Activity;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Insets;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Base64;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONObject;

import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Live E2EE remote screen mirroring & interactive touch/pointer control viewer (#308).
 * Renders remote JPEG/PNG frames, shows live FPS/transport/latency telemetry pill,
 * dispatches normalized [0.0, 1.0] `stream.input` gestures with `generation_epoch`,
 * and offers a 1-tap Stop / Release Control action in Caliber v2.0 DayNight theme.
 */
public final class LiveScreenMirrorActivity extends Activity implements ChaosRelayService.StreamListener {
    static final String EXTRA_TARGET_DEVICE_ID = "target_device_id";
    static final String EXTRA_TARGET_NICKNAME = "target_nickname";
    static final String EXTRA_TARGET_PLATFORM = "target_platform";
    static final String EXTRA_TRANSPORT = "transport";

    private static final int MAX_FRAME_B64_CHARS = 2 * 1024 * 1024;
    private static final int MAX_DECODE_DIM = 1920;

    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService decodeExec = Executors.newSingleThreadExecutor();
    private final AtomicBoolean decodeInFlight = new AtomicBoolean(false);
    private String targetDeviceId = "";
    private String targetNickname = "remote";
    private String targetPlatform = "desktop";
    private String transportLabel = "WSS";
    private long generationEpoch = 1L;
    private int currentFps = 0;
    private long lastLatencyMs = 0L;
    private boolean latencyFromTimestamp = false;
    private boolean streamingActive = false;

    private LinearLayout rootLayout;
    private TextView titleView;
    private TextView telemetryPill;
    private TextView statusBannerView;
    private ImageView frameView;
    private Button stopReleaseBtn;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getWindow() != null) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        if (getIntent() != null) {
            targetDeviceId = nonEmpty(getIntent().getStringExtra(EXTRA_TARGET_DEVICE_ID), "desktop");
            targetNickname = nonEmpty(getIntent().getStringExtra(EXTRA_TARGET_NICKNAME), targetDeviceId);
            targetPlatform = nonEmpty(getIntent().getStringExtra(EXTRA_TARGET_PLATFORM), "desktop");
            transportLabel = nonEmpty(getIntent().getStringExtra(EXTRA_TRANSPORT), "WSS");
        }
        buildUi();
        applyTheme();
    }

    @Override
    protected void onStart() {
        super.onStart();
        ChaosRelayService.setStreamListener(this);
        sendStreamStart();
    }

    @Override
    protected void onStop() {
        ChaosRelayService.setStreamListener(null);
        if (streamingActive) {
            sendStreamStop(false);
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        decodeExec.shutdownNow();
        super.onDestroy();
    }

    private void buildUi() {
        final int pad = dp(14);
        rootLayout = new LinearLayout(this);
        rootLayout.setOrientation(LinearLayout.VERTICAL);
        rootLayout.setPadding(pad, pad, pad, pad);
        rootLayout.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets sys = insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            v.setPadding(pad + sys.left, pad + sys.top, pad + sys.right, pad + sys.bottom);
            return insets;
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
        telemetryPill.setPadding(dp(10), dp(4), dp(10), dp(4));

        header.addView(titleView);
        header.addView(telemetryPill);
        rootLayout.addView(header);

        statusBannerView = new TextView(this);
        statusBannerView.setText("Connecting E2EE stream to " + targetNickname + "...");
        statusBannerView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        statusBannerView.setPadding(0, dp(8), 0, dp(8));
        rootLayout.addView(statusBannerView);

        frameView = new ImageView(this);
        frameView.setScaleType(ImageView.ScaleType.FIT_CENTER);
        frameView.setContentDescription("Live remote screen mirror canvas");
        LinearLayout.LayoutParams fvLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        fvLp.topMargin = dp(6);
        fvLp.bottomMargin = dp(10);
        frameView.setLayoutParams(fvLp);
        frameView.setOnTouchListener((v, event) -> handleCanvasTouch(v, event));
        rootLayout.addView(frameView);

        stopReleaseBtn = new Button(this);
        stopReleaseBtn.setText("Stop & Release Control");
        stopReleaseBtn.setAllCaps(false);
        stopReleaseBtn.setTypeface(Typeface.DEFAULT_BOLD);
        stopReleaseBtn.setPadding(dp(14), dp(11), dp(14), dp(11));
        stopReleaseBtn.setOnClickListener(v -> {
            sendStreamStop(true);
            finish();
        });
        rootLayout.addView(stopReleaseBtn);

        setContentView(rootLayout);
        rootLayout.requestApplyInsets();
    }

    private boolean handleCanvasTouch(View v, MotionEvent event) {
        if (event == null || v.getWidth() <= 0 || v.getHeight() <= 0) {
            return false;
        }
        int action = event.getActionMasked();
        if (action != MotionEvent.ACTION_UP && action != MotionEvent.ACTION_DOWN) {
            return true;
        }
        if (action == MotionEvent.ACTION_UP) {
            double normX = Math.max(0.0, Math.min(1.0, (double) event.getX() / (double) v.getWidth()));
            double normY = Math.max(0.0, Math.min(1.0, (double) event.getY() / (double) v.getHeight()));
            sendNormalizedInput("tap", normX, normY);
        }
        return true;
    }

    private void sendStreamStart() {
        streamingActive = true;
        try {
            JSONObject msg = new JSONObject()
                    .put("type", "stream.start")
                    .put("src_device_id", ChaosConfigStore.get(this).deviceNickname())
                    .put("dst_device_id", targetDeviceId)
                    .put("host_device_id", targetDeviceId)
                    .put("viewer_device_id", ChaosConfigStore.get(this).deviceNickname())
                    .put("requested_fps", 30)
                    .put("request_control", true)
                    .put("viewer_visible", true);
            ChaosRelayService.sendStreamMessageAsync(msg);
        } catch (Throwable ignored) {
        }
    }

    private void sendStreamStop(boolean releaseTakeover) {
        streamingActive = false;
        try {
            JSONObject msg = new JSONObject()
                    .put("type", "stream.stop")
                    .put("src_device_id", ChaosConfigStore.get(this).deviceNickname())
                    .put("dst_device_id", targetDeviceId)
                    .put("host_device_id", targetDeviceId)
                    .put("viewer_device_id", ChaosConfigStore.get(this).deviceNickname())
                    .put("takeover", releaseTakeover);
            ChaosRelayService.sendStreamMessageAsync(msg);
        } catch (Throwable ignored) {
        }
    }

    private void sendNormalizedInput(String action, double normX, double normY) {
        try {
            JSONObject msg = new JSONObject()
                    .put("type", "stream.input")
                    .put("src_device_id", ChaosConfigStore.get(this).deviceNickname())
                    .put("dst_device_id", targetDeviceId)
                    .put("host_device_id", targetDeviceId)
                    .put("sender_device_id", ChaosConfigStore.get(this).deviceNickname())
                    .put("action", action)
                    .put("norm_x", normX)
                    .put("norm_y", normY)
                    .put("generation_epoch", generationEpoch);
            ChaosRelayService.sendStreamMessageAsync(msg);
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onStreamMessage(JSONObject msg) {
        if (msg == null) return;
        final String msgType = msg.optString("type", "");
        final JSONObject payload = msg.optJSONObject("payload");
        final JSONObject src = payload != null ? payload : msg;
        final String msgHost = OwnerPolicy.resolveAuthoritativeStreamHost(
                msg.optString("src_device_id", ""),
                msg.optString("host_device_id", ""),
                payload != null ? payload.optString("host_device_id", "") : "");
        final boolean isTargetHost = OwnerPolicy.isMatchingStreamHost(msgHost, targetDeviceId, targetNickname);
        final String b64 = src.optString("jpeg_base64", src.optString("frame_b64", ""));

        if (OwnerPolicy.shouldDecodeStreamFrame(msgType, msgHost, targetDeviceId, targetNickname)
                && !b64.isEmpty()
                && b64.length() <= MAX_FRAME_B64_CHARS
                && decodeInFlight.compareAndSet(false, true)) {
            try {
                decodeExec.execute(() -> {
                    try {
                        byte[] raw = Base64.decode(b64, Base64.DEFAULT);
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
                                if (!isFinishing() && !isDestroyed()) {
                                    frameView.setImageBitmap(bmp);
                                } else {
                                    bmp.recycle();
                                }
                            });
                        }
                    } catch (Throwable ignored) {
                    } finally {
                        decodeInFlight.set(false);
                    }
                });
            } catch (Throwable ignored) {
                decodeInFlight.set(false);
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
                statusBannerView.setText("Control revoked by local user takeover (epoch " + generationEpoch + ").");
            } else if ("SECURE_SURFACE_PROTECTED".equals(state)) {
                statusBannerView.setText("Remote window is FLAG_SECURE protected (0 fps).");
                currentFps = 0;
            } else if ("IDLE_LINK_REST".equals(state)) {
                statusBannerView.setText("Idle link rest (0 fps).");
                currentFps = 0;
            } else if (!state.isEmpty()) {
                statusBannerView.setText("Streaming (" + state + ", epoch " + generationEpoch + ") — tap canvas to control.");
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
        rootLayout.setBackgroundColor(p.bgPage);
        titleView.setTextColor(p.textPrimary);
        statusBannerView.setTextColor(p.textSecondary);

        GradientDrawable pillBg = new GradientDrawable();
        pillBg.setColor(p.pillOkBg);
        if (p.dark) {
            pillBg.setStroke(Math.max(1, dp(1)), p.border);
        }
        pillBg.setCornerRadius(dp(999));
        telemetryPill.setBackground(pillBg);
        telemetryPill.setTextColor(p.pillOkFg);
        CharSequence rawPill = telemetryPill.getText();
        String pillTxt = rawPill == null ? "" : rawPill.toString();
        String cleanPill = pillTxt.startsWith("● ") ? pillTxt.substring(2) : pillTxt;
        telemetryPill.setText(p.dark ? "● " + cleanPill : cleanPill);

        GradientDrawable canvasBg = new GradientDrawable();
        canvasBg.setColor(p.bgConsole);
        canvasBg.setCornerRadius(dp(12));
        canvasBg.setStroke(dp(1), p.border);
        frameView.setBackground(canvasBg);

        GradientDrawable btnBg = new GradientDrawable();
        btnBg.setColor(p.accentPrimary);
        btnBg.setCornerRadius(dp(11));
        if (p.dark) {
            btnBg.setStroke(Math.max(1, dp(1)), p.border);
        }
        stopReleaseBtn.setBackground(btnBg);
        stopReleaseBtn.setTextColor(p.accentOnPrimary);
    }

    private static String nonEmpty(String val, String fallback) {
        return (val == null || val.trim().isEmpty()) ? fallback : val.trim();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
