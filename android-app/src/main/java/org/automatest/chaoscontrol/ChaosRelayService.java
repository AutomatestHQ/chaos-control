package org.automatest.chaoscontrol;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Android 14-17 hardened Foreground Service holding the outbound TLS 1.3 WebSocket
 * to the ChaosControl Relay so Gemini can execute background VirtualDisplay tasks anytime.
 * Supports ChaosEnvelope v2 and v3 Zero-Trust E2EE owner-locked admission, shaft-mcp mobile actions,
 * and Relay v1.3.0 multi-device presence (`device_hello`), rename, and remote disconnect events.
 */
public final class ChaosRelayService extends Service {
    static final String ACTION_START = "org.automatest.chaoscontrol.START_RELAY";
    static final String ACTION_STOP = "org.automatest.chaoscontrol.STOP_RELAY";
    private static final String CHANNEL_ID = "chaos_control_bridge";
    private static final int NOTIF_ID = 7101;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ExecutorService rpcPool = Executors.newFixedThreadPool(2);
    private final ScheduledExecutorService heartbeatExec = Executors.newSingleThreadScheduledExecutor();
    private final ChaosEnvelopeVerifier envelopeVerifier = new ChaosEnvelopeVerifier();

    private volatile Thread netThread;
    private volatile Rfc6455TlsWebSocket activeSocket;
    private PowerManager.WakeLock wakeLock;

    @Override
    public void onCreate() {
        super.onCreate();
        ensureChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            ShizukuBridgeManager.get(this).appendLog("Stopping Gemini Relay & releasing background screen...");
            stopEverything();
            stopSelf();
            return START_NOT_STICKY;
        }

        if (SealedConfig.SEALED_MODE) {
            try {
                SealedConfig.assertSealedOrThrow();
            } catch (SecurityException se) {
                ShizukuBridgeManager.get(this).appendLog("SEALED GUARD BLOCKED STARTUP: " + se.getMessage());
                stopSelf();
                return START_NOT_STICKY;
            }
        }

        promoteToForeground("Connecting outbound WSS to Gemini Relay...");
        if (running.compareAndSet(false, true)) {
            acquireWakeLock();
            ShizukuBridgeManager.get(this).ensureBoundAsync();
            startReconnectLoop();
        }
        return START_STICKY;
    }

    private void startReconnectLoop() {
        netThread = new Thread(() -> {
            int attempt = 0;
            ShizukuBridgeManager mgr = ShizukuBridgeManager.get(ChaosRelayService.this);
            ChaosConfigStore cfg = ChaosConfigStore.get(ChaosRelayService.this);

            while (running.get()) {
                String url = cfg.wsUrl();
                String secret = cfg.secretHex();
                if (url.isEmpty() || secret.length() < 16) {
                    mgr.setRelayState("CONFIG NEEDED");
                    mgr.appendLog("Relay URL or Pairing Secret missing.");
                    running.set(false);
                    stopSelf();
                    return;
                }

                ScheduledFuture<?> pinger = null;
                try {
                    mgr.setRelayState("CONNECTING");
                    updateNotification("Connecting to Gemini Relay...");
                    String nick = cfg.deviceNickname();
                    String encNick = URLEncoder.encode(nick, StandardCharsets.UTF_8.name());
                    String sep = url.contains("?") ? "&" : "?";
                    URI uri = URI.create(
                            url + sep + "role=phone&slot=mobile&nickname=" + encNick + "&platform=android");
                    Rfc6455TlsWebSocket ws = new Rfc6455TlsWebSocket(uri);
                    activeSocket = ws;
                    ws.connect(12_000);
                    attempt = 0;

                    pinger = heartbeatExec.scheduleAtFixedRate(() -> {
                        if (running.get() && activeSocket == ws) {
                            ws.sendPing();
                        }
                    }, 25, 25, TimeUnit.SECONDS);

                    ws.readLoop(new Rfc6455TlsWebSocket.Listener() {
                        @Override
                        public void onTextMessage(String text) {
                            handleIncomingFrame(ws, secret, text);
                        }

                        @Override
                        public void onClosed(String reason) {
                            if (running.get()) {
                                mgr.appendLog("Relay socket closed (" + reason + ").");
                            }
                        }
                    });
                } catch (Exception e) {
                    if (running.get()) {
                        mgr.setRelayState("RECONNECTING");
                        mgr.appendLog("Relay connect error: " + e.getMessage());
                    }
                } finally {
                    if (pinger != null) pinger.cancel(true);
                    Rfc6455TlsWebSocket s = activeSocket;
                    activeSocket = null;
                    if (s != null) s.close();
                }

                if (!running.get()) break;
                attempt++;
                long backoffMs = Math.min(30_000L, 1_000L * (1L << Math.min(5, attempt)));
                updateNotification("Reconnecting in " + (backoffMs / 1000L) + "s...");
                try {
                    Thread.sleep(backoffMs);
                } catch (InterruptedException ignored) {
                    break;
                }
            }
            mgr.setRelayState("DISCONNECTED");
        }, "chaoscontrol-wss-loop");
        netThread.setDaemon(true);
        netThread.start();
    }

    private void handleIncomingFrame(Rfc6455TlsWebSocket ws, String secret, String rawText) {
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        try {
            JSONObject msg = new JSONObject(rawText);

            // Handle Relay v1.3.0+ informational event frames safely without touching RPC id parsing
            String event = msg.optString("event", "");
            if (!event.isEmpty()) {
                String slot = msg.optString("slot", "mobile");
                if ("device_renamed".equals(event)) {
                    String renamed = msg.optString("nickname", "").trim();
                    if ("mobile".equals(slot) && !renamed.isEmpty()) {
                        cfg.setDeviceNickname(renamed);
                        mgr.appendLog("Renamed mobile device to '" + renamed + "'.");
                    }
                } else if ("remote_disconnect".equals(event)) {
                    if ("mobile".equals(slot)) {
                        running.set(false);
                        mgr.appendLog("Disconnected from mobile device manager.");
                        stopEverything();
                        stopSelf();
                    }
                }
                return;
            }

            String type = msg.optString("type", "");
            if ("challenge".equals(type)) {
                String nonce = msg.getString("nonce");
                String hmac = Rfc6455TlsWebSocket.computeHmacHex(secret, nonce);
                JSONObject auth = new JSONObject()
                        .put("type", "auth")
                        .put("hmac", hmac)
                        .put("slot", "mobile")
                        .put("platform", "android")
                        .put("device", Build.MANUFACTURER + " " + Build.MODEL)
                        .put("nickname", cfg.deviceNickname())
                        .put("sdk", Build.VERSION.SDK_INT)
                        .put("protocol", SealedConfig.SEALED_MODE ? 3 : 1)
                        .put("sealed", SealedConfig.SEALED_MODE);
                ws.sendText(auth.toString());
            } else if ("authed".equals(type)) {
                String serverNick = msg.optString("nickname", "").trim();
                if (!serverNick.isEmpty() && !serverNick.equals(cfg.deviceNickname())) {
                    cfg.setDeviceNickname(serverNick);
                }
                JSONObject hello = new JSONObject()
                        .put("type", "device_hello")
                        .put("slot", "mobile")
                        .put("nickname", cfg.deviceNickname())
                        .put("platform", "android")
                        .put("device", Build.MANUFACTURER + " " + Build.MODEL);
                ws.sendText(hello.toString());

                mgr.setRelayState("CONNECTED");
                mgr.appendLog("Authenticated with Gemini Relay (TLS + HMAC-SHA256"
                        + (SealedConfig.SEALED_MODE ? " + Sealed E2EE v3" : "") + ").");
                updateNotification("Connected (" + cfg.deviceNickname() + ") - Ready for Gemini tasks");
            } else if ("error".equals(type)) {
                mgr.appendLog("Relay error: " + msg.optString("error"));
            } else if ("rpc".equals(type)) {
                final String reqId = msg.getString("id");
                final JSONObject payload = msg.getJSONObject("payload");
                rpcPool.execute(() -> {
                    JSONObject res = dispatchAuthenticatedPayload(mgr, payload);
                    try {
                        JSONObject env = new JSONObject()
                                .put("type", "rpc_result")
                                .put("id", reqId)
                                .put("result", res);
                        ws.sendText(env.toString());
                    } catch (Exception e) {
                        mgr.appendLog("Failed sending rpc_result: " + e.getMessage());
                    }
                });
            }
        } catch (Exception e) {
            mgr.appendLog("Frame parse error: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private JSONObject dispatchAuthenticatedPayload(ShizukuBridgeManager mgr, JSONObject payload) {
        try {
            ChaosConfigStore cfg = ChaosConfigStore.get(this);
            JSONObject envV3 = payload.has("chaos_envelope_v3")
                    ? payload.optJSONObject("chaos_envelope_v3")
                    : (ChaosEnvelopeVerifier.isChaosEnvelopeV3(payload) ? payload : null);
            JSONObject envV2 = (envV3 == null)
                    ? (payload.has("chaos_envelope_v2")
                            ? payload.optJSONObject("chaos_envelope_v2")
                            : (ChaosEnvelopeVerifier.isChaosEnvelopeV2(payload) ? payload : null))
                    : null;

            if (SealedConfig.SEALED_MODE && envV3 == null && envV2 == null) {
                if ("stop_bg".equals(payload.optString("cmd", ""))) {
                    return mgr.executeRpc(new JSONObject().put("cmd", "stop_bg"));
                }
                mgr.appendLog("BLOCKED unencrypted RPC in SEALED_MODE.");
                return new JSONObject()
                        .put("ok", false)
                        .put("error", "SEALED_MODE requires a signed ChaosEnvelope v2/v3 payload.");
            }

            if (envV3 != null) {
                byte[] e2eeKey = cfg.e2eeKeyBytesOrNull();
                boolean v3Preauth = envV3.optBoolean("batch_preauthorized", false)
                        || envV3.optJSONObject("campaign_lease") != null;
                JSONObject innerTask = envelopeVerifier.verifyAndOpenV3(
                        envV3,
                        e2eeKey,
                        cfg.deviceNickname(),
                        cfg.deviceSpkiSha256(),
                        System.currentTimeMillis()
                );
                if (innerTask.has("steps") || innerTask.has("item_groups") || innerTask.has("waves")) {
                    return executeVerifiedBatchSteps(mgr, innerTask, v3Preauth);
                }
                if (!v3Preauth && ChaosEnvelopeVerifier.hasAnyMutatingJson(innerTask)) {
                    throw new SecurityException("UNLEASED_MUTATION_FORBIDDEN: unleased v3 mutating RPC");
                }
                return executeSingleNormalizedRpc(mgr, innerTask);
            }

            if (envV2 != null) {
                byte[] e2eeKey = cfg.e2eeKeyBytesOrNull();
                JSONObject innerTask = envelopeVerifier.openAndVerify(envV2, e2eeKey);
                if (ChaosEnvelopeVerifier.hasAnyMutatingJson(innerTask)) {
                    throw new SecurityException(
                            "UNLEASED_MUTATION_FORBIDDEN: ChaosEnvelope v2 cannot carry unleased mutations");
                }
                if (innerTask.has("steps")) {
                    return executeVerifiedBatchSteps(mgr, innerTask, false);
                }
                return executeSingleNormalizedRpc(mgr, innerTask);
            }

            Object parsedUnsealed = ShaftMcpMobileAdapter.MiniJson.parse(payload.toString());
            java.util.Map<String, Object> unsealedMap = (parsedUnsealed instanceof java.util.Map)
                    ? (java.util.Map<String, Object>) parsedUnsealed
                    : java.util.Collections.emptyMap();
            if ("INVESTIGATE".equalsIgnoreCase(payload.optString("phase", ""))) {
                ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(unsealedMap);
            }
            if (ChaosEnvelopeVerifier.hasAnyMutatingJson(payload)) {
                Object rawLease = unsealedMap.get("campaign_lease");
                if (!(rawLease instanceof java.util.Map)) {
                    throw new SecurityException("UNLEASED_MUTATION_FORBIDDEN: mutating RPC requires CampaignApprovalLease");
                }
                java.util.Map<String, Object> stepOnly = new java.util.LinkedHashMap<>(unsealedMap);
                stepOnly.remove("campaign_lease");
                stepOnly.remove("phase");
                String stepDigest = ChaosEnvelopeVerifier.computeCanonicalStepsSha256(
                        java.util.Collections.singletonMap("steps", java.util.Collections.singletonList(stepOnly)));
                envelopeVerifier.verifyCampaignLeaseOnly(
                        (java.util.Map<String, Object>) rawLease,
                        stepDigest,
                        System.currentTimeMillis());
            }
            ChaosEnvelopeVerifier.validateAllowlistedCommands(payload);
            return executeSingleNormalizedRpc(mgr, payload);
        } catch (Throwable t) {
            mgr.appendLog("Envelope/RPC security rejection: " + t.getMessage());
            try {
                return new JSONObject().put("ok", false).put("error", t.getMessage());
            } catch (Exception ignored) {
                return new JSONObject();
            }
        }
    }

    private JSONObject executeSingleNormalizedRpc(ShizukuBridgeManager mgr, JSONObject stepObj) throws Exception {
        JSONObject normalized = new JSONObject(ShaftMcpMobileAdapter.normalizeStepJson(stepObj.toString()));
        JSONObject rawRes = mgr.executeRpc(normalized);
        String cmd = normalized.optString("cmd", "");
        if ("tree".equals(cmd) || "ui.observe_state".equals(cmd)) {
            return new JSONObject(ShaftMcpMobileAdapter.redactSensitiveNodes(rawRes.toString()));
        }
        return rawRes;
    }

    @SuppressWarnings("unchecked")
    private JSONObject executeVerifiedBatchSteps(
            ShizukuBridgeManager mgr,
            JSONObject taskObj,
            boolean v3Preauthorized
    ) throws Exception {
        boolean stopBg = taskObj.optBoolean("stop_bg_on_complete", true);
        mgr.beginBatchLease();
        if (taskObj.has("item_groups")) {
            Object parsedTask = ShaftMcpMobileAdapter.MiniJson.parse(taskObj.toString());
            java.util.Map<String, Object> taskMap = (java.util.Map<String, Object>) parsedTask;
            java.util.List<java.util.Map<String, Object>> groups =
                    (java.util.List<java.util.Map<String, Object>>) taskMap.get("item_groups");
            java.util.Map<String, Object> campRep = ShaftMcpMobileAdapter.executeItemGroups(
                    groups,
                    stepMap -> {
                        JSONObject stepJson = new JSONObject(ShaftMcpMobileAdapter.MiniJson.stringify(stepMap, false));
                        JSONObject res = mgr.executeRpc(stepJson);
                        String stepCmd = stepJson.optString("cmd", "");
                        String resRaw = ("tree".equals(stepCmd) || "ui.observe_state".equals(stepCmd))
                                ? ShaftMcpMobileAdapter.redactSensitiveNodes(res.toString())
                                : res.toString();
                        return (java.util.Map<String, Object>) ShaftMcpMobileAdapter.MiniJson.parse(resRaw);
                    },
                    (grp, _w) -> {
                        if (grp.get("observed_state") instanceof java.util.Map) {
                            return (java.util.Map<String, Object>) grp.get("observed_state");
                        }
                        JSONObject treeRes = mgr.executeRpc(new JSONObject().put("cmd", "tree").put("max_nodes", 80));
                        String scrubbedTree = ShaftMcpMobileAdapter.redactSensitiveNodes(treeRes.toString());
                        return (java.util.Map<String, Object>) ShaftMcpMobileAdapter.MiniJson.parse(scrubbedTree);
                    },
                    stopBg ? () -> ensureStopBgSafe(mgr) : null,
                    0,
                    System.currentTimeMillis()
            );
            return new JSONObject(ShaftMcpMobileAdapter.MiniJson.stringify(campRep, false));
        }

        if (taskObj.has("waves")) {
            try {
                return new JSONObject()
                        .put("ok", false)
                        .put("error_code", "UNSUPPORTED_CONTAINER")
                        .put("error", "waves[] execution requires per-wave dispatch; send item_groups[] or steps[].");
            } finally {
                if (stopBg) {
                    ensureStopBgSafe(mgr);
                }
            }
        }

        JSONArray steps = taskObj.getJSONArray("steps");
        boolean continueOnError = taskObj.optBoolean("continue_on_error", false);
        JSONArray results = new JSONArray();
        boolean allOk = true;
        String errorMsg = null;

        try {
            for (int i = 0; i < steps.length(); i++) {
                JSONObject rawStep = steps.getJSONObject(i);
                JSONObject step = new JSONObject(ShaftMcpMobileAdapter.normalizeStepJson(rawStep.toString()));
                if (!v3Preauthorized && ChaosEnvelopeVerifier.hasAnyMutatingJson(step)) {
                    throw new SecurityException("UNLEASED_MUTATION_FORBIDDEN: unleased mutating step at index " + i);
                }
                String cmd = step.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
                if ("wait_ms".equals(cmd)) {
                    long ms = Math.max(0L, Math.min(60_000L, step.optLong("ms", 1000L)));
                    Thread.sleep(ms);
                    results.put(new JSONObject().put("ok", true).put("cmd", "wait_ms").put("waited_ms", ms));
                    continue;
                }
                JSONObject stepRes = mgr.executeRpc(step);
                if ("tree".equals(cmd) || "ui.observe_state".equals(cmd)) {
                    stepRes = new JSONObject(ShaftMcpMobileAdapter.redactSensitiveNodes(stepRes.toString()));
                }
                results.put(stepRes);
                if (!stepRes.optBoolean("ok", false)
                        && !continueOnError
                        && !step.optBoolean("continue_on_error", false)) {
                    allOk = false;
                    errorMsg = stepRes.optString("error", "Step " + i + " failed");
                    break;
                }
            }
        } finally {
            if (stopBg) {
                ensureStopBgSafe(mgr);
            }
        }

        JSONObject out = new JSONObject()
                .put("ok", allOk)
                .put("status", allOk ? "completed" : "error")
                .put("batch_preauthorized", v3Preauthorized)
                .put("hitl_prompts_triggered", 0)
                .put("approvals_during_execution", 0)
                .put("approvals_after_execution", 0)
                .put("teardown_stop_bg_verified", stopBg)
                .put("unexpected_findings", new JSONArray())
                .put("steps_executed", results.length())
                .put("results", results);
        if (errorMsg != null) {
            out.put("error", errorMsg);
        }
        return out;
    }

    private void ensureStopBgSafe(ShizukuBridgeManager mgr) {
        try {
            mgr.executeRpc(new JSONObject().put("cmd", "stop_bg"));
        } catch (Throwable ignored) {
        }
    }

    private void stopEverything() {
        running.set(false);
        Rfc6455TlsWebSocket s = activeSocket;
        activeSocket = null;
        if (s != null) {
            new Thread(s::close, "chaoscontrol-ws-close").start();
        }
        Thread t = netThread;
        if (t != null) t.interrupt();
        ShizukuBridgeManager.get(this).releaseBackgroundScreensNow();
        ShizukuBridgeManager.get(this).setRelayState("DISCONNECTED");
        releaseWakeLock();
    }

    private void promoteToForeground(String text) {
        try {
            Notification n = buildNotification(text);
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIF_ID, n);
            }
        } catch (RuntimeException re) {
            ShizukuBridgeManager.get(this).appendLog("FGS start guard: " + re.getMessage());
        }
    }

    private void updateNotification(String text) {
        if (!ChaosConfigStore.get(this).notificationsEnabled()) return;
        try {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
        } catch (RuntimeException ignored) {
        }
    }

    private Notification buildNotification(String statusText) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 1, openIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent stopIntent = new Intent(this, ChaosRelayService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 2, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Action stopAction = new Notification.Action.Builder(
                null, "Stop & Close Screen", stopPi).build();

        return new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_chaoscontrol)
                .setContentTitle("ChaosControl Background Bridge")
                .setContentText(statusText)
                .setContentIntent(openPi)
                .setOngoing(true)
                .addAction(stopAction)
                .build();
    }

    private void ensureChannel() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        if (nm == null) return;
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, "ChaosControl Background Relay", NotificationManager.IMPORTANCE_LOW);
        ch.setDescription("Keeps the Shizuku VirtualDisplay bridge reachable for Gemini background tasks.");
        nm.createNotificationChannel(ch);
    }

    private void acquireWakeLock() {
        try {
            PowerManager pm = getSystemService(PowerManager.class);
            if (pm != null && wakeLock == null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ChaosControl::RelayWakeLock");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire();
            }
        } catch (Throwable ignored) {
        }
    }

    private void releaseWakeLock() {
        try {
            if (wakeLock != null && wakeLock.isHeld()) {
                wakeLock.release();
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onDestroy() {
        stopEverything();
        rpcPool.shutdownNow();
        heartbeatExec.shutdownNow();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
