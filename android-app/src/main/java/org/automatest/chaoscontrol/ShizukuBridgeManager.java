package org.automatest.chaoscontrol;

import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import org.json.JSONObject;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import rikka.shizuku.Shizuku;

/**
 * Coordinates Shizuku permission checks, uid-2000 UserService binding,
 * Display-0 isolation policy, and live UI telemetry.
 */
final class ShizukuBridgeManager {
    static final int SHIZUKU_REQ_CODE = 4201;
    static final long BATCH_LEASE_WATCHDOG_MS = 90_000L;
    private static volatile ShizukuBridgeManager instance;

    interface StatusListener {
        void onStateChanged();
    }

    private final Context appCtx;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final CopyOnWriteArrayList<StatusListener> listeners = new CopyOnWriteArrayList<>();
    private final AuditLogBuffer auditLog = new AuditLogBuffer();
    private final Shizuku.UserServiceArgs serviceArgs;
    private final Object takeoverLock = new Object();
    private final CommandQueueGate queueGate = new CommandQueueGate();
    private final OwnerPolicy.CommandTrace commandTrace = new OwnerPolicy.CommandTrace(100);
    private final AtomicLong generationEpoch = new AtomicLong(1L);
    private final AtomicLong userStopCancelSeq = new AtomicLong(0L);
    private final AtomicBoolean userStopRequested = new AtomicBoolean(false);
    private final ExecutorService stopCleanupExec = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "chaoscontrol-stop-cleanup");
        t.setDaemon(true);
        return t;
    });

    private volatile IChaosBgService userService;
    private volatile boolean binding = false;
    private volatile boolean batchLeaseWarm = false;
    private volatile long lastBatchActivityMs = 0L;
    private volatile String relayState = "DISCONNECTED";
    private volatile String activeTransport = "";
    private volatile String transportBanner = "";
    private volatile String activeTransportPath = "";
    private volatile String lastFailureClass = "";
    private volatile long nextRetryAtMs = 0L;
    private volatile long beaconAgeMs = -1L;
    private volatile String circuitSummary = "";
    private volatile CountDownLatch bindLatch;
    private final Runnable batchWatchdogTask = () -> {
        if (batchLeaseWarm && (System.currentTimeMillis() - lastBatchActivityMs) >= BATCH_LEASE_WATCHDOG_MS) {
            batchLeaseWarm = false;
            appendLog("90s warm UserService lease watchdog triggered; releasing background displays.");
            releaseBackgroundScreensNow();
        }
    };

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            if (binder != null && binder.pingBinder()) {
                userService = IChaosBgService.Stub.asInterface(binder);
                binding = false;
                appendLog("Shizuku uid-2000 UserService connected.");
                CountDownLatch latch = bindLatch;
                if (latch != null) latch.countDown();
                notifyListeners();
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            userService = null;
            binding = false;
            appendLog("Shizuku uid-2000 UserService disconnected.");
            notifyListeners();
        }
    };

    private ShizukuBridgeManager(Context ctx) {
        this.appCtx = ctx.getApplicationContext();
        this.serviceArgs = new Shizuku.UserServiceArgs(
                new ComponentName(appCtx.getPackageName(), ChaosBgUserService.class.getName()))
                .daemon(false)
                .processNameSuffix("chaosbg")
                .debuggable(false)
                .version(ChaosBgUserService.ENGINE_VERSION);

        Shizuku.addBinderReceivedListenerSticky(() -> {
            appendLog("Shizuku binder received (uid=" + safeShizukuUid() + ").");
            notifyListeners();
        });
        Shizuku.addBinderDeadListener(() -> {
            userService = null;
            binding = false;
            appendLog("Shizuku binder died.");
            notifyListeners();
        });
        Shizuku.addRequestPermissionResultListener((requestCode, grantResult) -> {
            if (requestCode == SHIZUKU_REQ_CODE) {
                appendLog("Shizuku permission result: " + (grantResult == PackageManager.PERMISSION_GRANTED ? "GRANTED" : "DENIED"));
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    ensureBoundAsync();
                }
                notifyListeners();
            }
        });
        ChaosGuideOverlayManager.get(appCtx).setOnUserStopCallback(this::onUserStopGuide);
    }

    static ShizukuBridgeManager get(Context ctx) {
        if (instance == null) {
            synchronized (ShizukuBridgeManager.class) {
                if (instance == null) {
                    instance = new ShizukuBridgeManager(ctx);
                }
            }
        }
        return instance;
    }

    boolean isShizukuRunning() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    boolean hasShizukuPermission() {
        if (!isShizukuRunning()) return false;
        try {
            return Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    private static int safeShizukuUid() {
        try { return Shizuku.getUid(); } catch (Throwable t) { return -1; }
    }

    boolean isUserServiceBound() {
        IChaosBgService svc = userService;
        return svc != null && svc.asBinder().pingBinder();
    }

    String relayState() { return relayState; }
    String activeTransport() { return activeTransport; }
    String transportBanner() { return transportBanner; }
    String activeTransportPath() { return activeTransportPath; }
    String lastFailureClass() { return lastFailureClass; }
    long nextRetryAtMs() { return nextRetryAtMs; }
    long beaconAgeMs() { return beaconAgeMs; }
    String circuitSummary() { return circuitSummary; }

    private volatile boolean oemFreezeDetected = false;
    private volatile long lastOemFreezeGapMs = 0L;

    boolean hasOemFreezeDetected() { return oemFreezeDetected; }
    long lastOemFreezeGapMs() { return lastOemFreezeGapMs; }

    void recordOemFreezeDetected(long gapMs) {
        this.oemFreezeDetected = true;
        this.lastOemFreezeGapMs = Math.max(0L, gapMs);
        notifyListeners();
    }

    void clearOemFreezeDetected() {
        if (this.oemFreezeDetected) {
            this.oemFreezeDetected = false;
            notifyListeners();
        }
    }

    void setRelayState(String state) {
        this.relayState = state;
        if ("DISCONNECTED".equals(state)) {
            this.activeTransport = "";
            this.activeTransportPath = "";
            this.nextRetryAtMs = 0L;
        }
        notifyListeners();
    }

    void setTransportStatus(String transport, String banner) {
        this.activeTransport = transport == null ? "" : transport.trim();
        this.transportBanner = banner == null ? "" : banner.trim();
        notifyListeners();
    }

    void updateTransportDiagnostics(
            String activePath,
            String failureClass,
            long nextRetryAtMs,
            long beaconAgeMs,
            String circuitSummary
    ) {
        this.activeTransportPath = activePath == null ? "" : activePath.trim();
        this.lastFailureClass = failureClass == null ? "" : failureClass.trim();
        this.nextRetryAtMs = Math.max(0L, nextRetryAtMs);
        this.beaconAgeMs = beaconAgeMs;
        this.circuitSummary = circuitSummary == null ? "" : circuitSummary.trim();
        notifyListeners();
    }

    void requestPermissionIfNeeded() {
        if (!isShizukuRunning()) {
            appendLog("Cannot request permission: Shizuku is not running. Open Shizuku and start Wireless Debugging first.");
            return;
        }
        if (hasShizukuPermission()) {
            ensureBoundAsync();
            return;
        }
        try {
            Shizuku.requestPermission(SHIZUKU_REQ_CODE);
        } catch (Throwable t) {
            appendLog("Shizuku requestPermission error: " + t.getMessage());
        }
    }

    void ensureBoundAsync() {
        if (isUserServiceBound() || binding || !hasShizukuPermission()) return;
        binding = true;
        bindLatch = new CountDownLatch(1);
        try {
            Shizuku.bindUserService(serviceArgs, connection);
        } catch (Throwable t) {
            binding = false;
            appendLog("bindUserService failed: " + t.getMessage());
        }
    }

    IChaosBgService awaitService(long timeoutMs) throws Exception {
        if (isUserServiceBound()) return userService;
        if (!isShizukuRunning()) {
            throw new IllegalStateException("Shizuku is not running on this phone.");
        }
        if (!hasShizukuPermission()) {
            throw new IllegalStateException("Shizuku permission has not been granted to ChaosControl.");
        }
        CountDownLatch latch;
        synchronized (this) {
            if (isUserServiceBound()) return userService;
            if (!binding || bindLatch == null) {
                binding = true;
                bindLatch = new CountDownLatch(1);
                mainHandler.post(() -> {
                    try {
                        Shizuku.bindUserService(serviceArgs, connection);
                    } catch (Throwable t) {
                        binding = false;
                        appendLog("bindUserService error: " + t.getMessage());
                        bindLatch.countDown();
                    }
                });
            }
            latch = bindLatch;
        }
        latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        if (!isUserServiceBound()) {
            throw new IllegalStateException("Timed out waiting for Shizuku uid-2000 UserService to bind.");
        }
        return userService;
    }

    void beginBatchLease() {
        batchLeaseWarm = true;
        touchBatchLease();
        ensureBoundAsync();
    }

    void touchBatchLease() {
        lastBatchActivityMs = System.currentTimeMillis();
        mainHandler.removeCallbacks(batchWatchdogTask);
        mainHandler.postDelayed(batchWatchdogTask, BATCH_LEASE_WATCHDOG_MS);
    }

    void clearBatchLeaseState() {
        batchLeaseWarm = false;
        mainHandler.removeCallbacks(batchWatchdogTask);
    }

    void endBatchLease() {
        clearBatchLeaseState();
        releaseBackgroundScreensNow();
    }

    boolean isBatchLeaseWarm() {
        return batchLeaseWarm && isUserServiceBound();
    }

    long currentGenerationEpoch() {
        return generationEpoch.get();
    }

    long currentCancelSeq() {
        return userStopCancelSeq.get();
    }

    long bumpTakeover() {
        synchronized (takeoverLock) {
            userStopRequested.set(true);
            userStopCancelSeq.incrementAndGet();
            return generationEpoch.incrementAndGet();
        }
    }

    long beginBatchGeneration(Long requiredEpoch) {
        synchronized (takeoverLock) {
            long current = generationEpoch.get();
            if (requiredEpoch != null && requiredEpoch < current) {
                throw new SecurityException(
                        "GENERATION_EPOCH_STALE: batch generation_epoch=" + requiredEpoch
                                + " invalidated by current epoch=" + current);
            }
            if (userStopRequested.get() && (requiredEpoch == null || requiredEpoch != current)) {
                throw new SecurityException(
                        "USER_STOPPED_GUIDE: explicit resume with current generation_epoch=" + current + " required after Stop Guide");
            }
            userStopRequested.set(false);
            return current;
        }
    }

    boolean isUserStopRequested() {
        return userStopRequested.get();
    }

    boolean isBatchCancelled(long startEpoch) {
        synchronized (takeoverLock) {
            return userStopRequested.get() || generationEpoch.get() != startEpoch;
        }
    }

    static boolean isTeardownCmd(String cmd, String surface) {
        return "stop_bg".equals(cmd)
                || "release".equals(cmd)
                || "internal.sleep_display_panel".equals(cmd)
                || "guide.clear".equals(cmd)
                || ("guide".equals(surface) && "clear".equals(cmd));
    }

    private boolean isStopCleanupCurrent(long stopEpoch) {
        synchronized (takeoverLock) {
            return userStopRequested.get() && generationEpoch.get() == stopEpoch;
        }
    }

    private long enforceEpochOrStopGate(JSONObject req, boolean isTeardown) {
        synchronized (takeoverLock) {
            long current = generationEpoch.get();
            if (isTeardown) {
                return current;
            }
            if (req.has("generation_epoch")) {
                Object rawEpoch = req.isNull("generation_epoch") ? null : req.opt("generation_epoch");
                long stepEpoch = parseStrictGenerationEpoch(rawEpoch);
                ChaosEnvelopeVerifier.validateGenerationEpoch(stepEpoch, current);
            } else if (userStopRequested.get()) {
                throw new SecurityException(
                        "USER_STOPPED_GUIDE: explicit resume with fresh generation_epoch required after Stop Guide");
            }
            return current;
        }
    }

    static long parseStrictGenerationEpoch(Object raw) {
        if (raw == null || raw instanceof Boolean) {
            throw new SecurityException("GENERATION_EPOCH_INVALID: generation_epoch must be an integer");
        }
        if (raw instanceof Byte || raw instanceof Short || raw instanceof Integer || raw instanceof Long) {
            return ((Number) raw).longValue();
        }
        if (raw instanceof BigInteger) {
            try {
                return ((BigInteger) raw).longValueExact();
            } catch (ArithmeticException ae) {
                throw new SecurityException("GENERATION_EPOCH_INVALID: generation_epoch out of range");
            }
        }
        if (raw instanceof BigDecimal) {
            try {
                return ((BigDecimal) raw).longValueExact();
            } catch (ArithmeticException ae) {
                throw new SecurityException("GENERATION_EPOCH_INVALID: generation_epoch must be an integer");
            }
        }
        throw new SecurityException("GENERATION_EPOCH_INVALID: generation_epoch must be an integer");
    }

    OwnerPolicy.CommandTrace commandTrace() {
        return commandTrace;
    }

    OwnerPolicy buildOwnerPolicy() {
        ChaosConfigStore cfg = ChaosConfigStore.get(appCtx);
        return new OwnerPolicy(cfg.blockedPackages(), cfg.allowMainDisplay());
    }

    int expireQueuedCommands() {
        return queueGate.expireAll();
    }

    void onUserStopGuide() {
        final long stopEpoch = bumpTakeover();
        int cancelledQueued = queueGate.expireAll();
        clearBatchLeaseState();
        appendLog("USER_STOPPED_GUIDE: generation_epoch=" + stopEpoch
                + "; cancelled_queued=" + cancelledQueued
                + "; aborting active batch and releasing background displays.");
        stopCleanupExec.execute(() -> {
            if (!isStopCleanupCurrent(stopEpoch)) {
                appendLog("Skipped stale Stop Guide cleanup for epoch=" + stopEpoch
                        + " (current=" + generationEpoch.get() + ").");
                return;
            }
            try {
                ChaosGuideOverlayManager.get(appCtx).clear();
            } catch (Throwable ignored) {
            }
            if (!isStopCleanupCurrent(stopEpoch)) {
                return;
            }
            stopBgBlocking();
        });
    }

    private JSONObject checkOwnerPolicySnapshot(
            String cmd,
            JSONObject req,
            boolean isTeardown,
            boolean wantsMain,
            OwnerPolicy policy,
            boolean paused,
            boolean allowMain,
            long tStartNs
    ) throws Exception {
        String effCmd = OwnerPolicy.resolvePolicyCommand(cmd, req.optString("keycode", ""));
        String targetPkg = req.optString("package", "").trim();
        boolean isDeeplinkWithoutExplicitPkg = ("deeplink".equals(effCmd) || "app.deeplink".equals(effCmd))
                && targetPkg.isEmpty();
        if (!isTeardown) {
            OwnerPolicy.Decision quickDec = policy.evaluateStep(effCmd, targetPkg, null, paused);
            // Only reject immediately for pause or blocked launch target; visible-package check runs on real windows.
            if (!quickDec.allowed && ("OWNER_PAUSED".equals(quickDec.errorCode)
                    || ("BLOCKED_APP_TARGET".equals(quickDec.errorCode) && !isDeeplinkWithoutExplicitPkg)
                    || "INVALID_COMMAND".equals(quickDec.errorCode))) {
                JSONObject denied = new JSONObject()
                        .put("ok", false)
                        .put("error_code", quickDec.errorCode)
                        .put("error", quickDec.reason);
                if (cmd.startsWith("stream.")) {
                    denied.put("cmd", cmd)
                            .put("target_fps", 0)
                            .put("state", "CAPTURE_ERROR");
                }
                recordTrace(cmd, false, quickDec.errorCode, tStartNs);
                return denied;
            }
        }
        if (wantsMain && !"ping".equals(effCmd) && !"session.close".equals(effCmd) && !isTeardown && !allowMain) {
            appendLog("BLOCKED Display-0 request (" + cmd + "): Allow Main Screen is OFF.");
            recordTrace(cmd, false, "MAIN_DISPLAY_LOCKED", tStartNs);
            JSONObject denied = new JSONObject()
                    .put("ok", false)
                    .put("error_code", "MAIN_DISPLAY_LOCKED")
                    .put("error", "Main screen (Display 0) access is locked in ChaosControl settings; use screen='background'.");
            if (cmd.startsWith("stream.")) {
                denied.put("cmd", cmd)
                        .put("target_fps", 0)
                        .put("state", "CAPTURE_ERROR");
            }
            return denied;
        }
        return null;
    }

    JSONObject executeRpc(JSONObject req) {
        long tStartNs = System.nanoTime();
        String cmd = req.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
        CommandQueueGate.Ticket ticket = null;
        boolean hudHidden = false;
        try {
            String surface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
            boolean isTeardown = isTeardownCmd(cmd, surface);
            final long entryEpoch = enforceEpochOrStopGate(req, isTeardown);
            boolean wantsMain = "foreground".equals(surface)
                    || "main".equalsIgnoreCase(req.optString("screen", "background").trim())
                    || req.optInt("display_id", -1) == 0;

            ChaosConfigStore cfg = ChaosConfigStore.get(appCtx);
            OwnerPolicy policy = buildOwnerPolicy();
            boolean paused = cfg.isPaused();
            boolean allowMain = policy.effectiveAllowMainDisplay(cfg.allowMainDisplay());
            JSONObject initialDeny = checkOwnerPolicySnapshot(cmd, req, isTeardown, wantsMain, policy, paused, allowMain, tStartNs);
            if (initialDeny != null) {
                return initialDeny;
            }

            if ("guide.annotate".equals(cmd) || ("guide".equals(surface) && "annotate".equals(cmd))) {
                JSONObject res = ChaosGuideOverlayManager.get(appCtx).annotate(req, () -> !isBatchCancelled(entryEpoch));
                recordTrace(cmd, res.optBoolean("ok", false), res.optString("error_code", ""), tStartNs);
                return res;
            }
            if ("guide.clear".equals(cmd) || ("guide".equals(surface) && "clear".equals(cmd))) {
                JSONObject res = ChaosGuideOverlayManager.get(appCtx).clear();
                recordTrace(cmd, res.optBoolean("ok", false), res.optString("error_code", ""), tStartNs);
                return res;
            }

            if (!isTeardown) {
                long deadlineMs = System.currentTimeMillis() + Math.max(1_000L, Math.min(60_000L, req.optLong("deadline_ms_delta", 30_000L)));
                ticket = queueGate.enqueue(cmd, deadlineMs, System.currentTimeMillis());
                CommandQueueGate.GateResult gate = queueGate.awaitTurn(ticket, System::currentTimeMillis);
                if (!gate.admitted) {
                    recordTrace(cmd, false, gate.errorCode, tStartNs);
                    return new JSONObject()
                            .put("ok", false)
                            .put("error_code", gate.errorCode)
                            .put("error", "Command rejected by queue gate: " + gate.errorCode);
                }
            }

            // Re-read owner policy immediately after queue wait (TOCTOU guard).
            paused = cfg.isPaused();
            policy = buildOwnerPolicy();
            allowMain = policy.effectiveAllowMainDisplay(cfg.allowMainDisplay());
            JSONObject postQueueDeny = checkOwnerPolicySnapshot(cmd, req, isTeardown, wantsMain, policy, paused, allowMain, tStartNs);
            if (postQueueDeny != null) {
                return postQueueDeny;
            }

            if (!isTeardown && !userStopRequested.get()) {
                touchBatchLease();
            }

            boolean hudObserve = wantsMain && (
                    "tree".equals(cmd) || "ui.observe_state".equals(cmd)
                            || "screenshot".equals(cmd) || "ui.screenshot".equals(cmd));
            if (hudObserve) {
                ChaosGuideOverlayManager.get(appCtx).hideAroundObserve();
                hudHidden = true;
            }

            // Fallback to opt-in AccessibilityService when Shizuku (uid 2000) is unavailable.
            if (!isUserServiceBound() && (!isShizukuRunning() || !hasShizukuPermission())) {
                if (ChaosAccessibilityService.isAvailable()) {
                    JSONObject fb = ChaosAccessibilityService.executeFallbackRpc(req, policy, paused, allowMain);
                    appendLog("RPC " + cmd + " [a11y_fallback] -> ok=" + fb.optBoolean("ok", false));
                    recordTrace(cmd, fb.optBoolean("ok", false), fb.optString("error_code", ""), tStartNs);
                    return fb;
                }
            }

            boolean warmHit = isUserServiceBound();
            long t0 = System.nanoTime();
            IChaosBgService svc = awaitService(6_000L);
            long binderMs = (System.nanoTime() - t0) / 1_000_000L;
            if (!isTeardown) {
                synchronized (takeoverLock) {
                    if (generationEpoch.get() != entryEpoch) {
                        throw new SecurityException(
                                "GENERATION_EPOCH_STALE: step invalidated during bind (entry="
                                        + entryEpoch + ", current=" + generationEpoch.get() + ")");
                    }
                    enforceEpochOrStopGate(req, false);
                }
            }
            // Re-read owner policy immediately after binder wait before dispatching (TOCTOU guard).
            paused = cfg.isPaused();
            policy = buildOwnerPolicy();
            allowMain = policy.effectiveAllowMainDisplay(cfg.allowMainDisplay());
            JSONObject postBindDeny = checkOwnerPolicySnapshot(cmd, req, isTeardown, wantsMain, policy, paused, allowMain, tStartNs);
            if (postBindDeny != null) {
                return postBindDeny;
            }
            JSONObject forwarded = new JSONObject(req.toString());
            forwarded.put("owner_paused", paused);
            forwarded.put("owner_allow_main_display", allowMain);
            forwarded.put("owner_blocked_packages", new org.json.JSONArray(policy.blockedPackages()));
            forwarded.put("client_pid", android.os.Process.myPid());
            String raw = reassembleChunked(svc, svc.executeJson(forwarded.toString()));
            if (!isTeardown && isBatchCancelled(entryEpoch)) {
                final long stopEpoch = generationEpoch.get();
                stopCleanupExec.execute(() -> {
                    if (isStopCleanupCurrent(stopEpoch) || (generationEpoch.get() > entryEpoch && !batchLeaseWarm)) {
                        stopBgBlocking();
                    }
                });
            }
            JSONObject resp = new JSONObject(raw);
            resp.put("warm_binder_hit", warmHit);
            resp.put("binder_ms", binderMs);
            if ("stop_bg".equals(cmd) || "release".equals(cmd)) {
                clearBatchLeaseState();
            }
            recordTrace(cmd, resp.optBoolean("ok", false), resp.optString("error_code", ""), tStartNs);
            appendLog("RPC " + cmd + " -> ok=" + resp.optBoolean("ok", false)
                    + (resp.has("display_id") ? " (display " + resp.optInt("display_id") + ")" : ""));
            return resp;
        } catch (Throwable t) {
            String errMsg = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
            String errCode = classifyRpcErrorCode(t, isShizukuRunning(), hasShizukuPermission());
            appendLog("RPC error (" + errCode + "): " + errMsg);
            try {
                recordTrace(cmd, false, errCode, tStartNs);
                JSONObject errObj = new JSONObject()
                        .put("ok", false)
                        .put("cmd", cmd)
                        .put("error_code", errCode)
                        .put("error", errMsg);
                if (cmd.startsWith("stream.")) {
                    errObj.put("target_fps", 0);
                    errObj.put("state", "CAPTURE_ERROR");
                }
                return errObj;
            } catch (Exception ignored) {
                return new JSONObject();
            }
        } finally {
            if (hudHidden) {
                ChaosGuideOverlayManager.get(appCtx).restoreAfterObserve();
            }
            if (ticket != null) {
                queueGate.release(ticket);
            }
        }
    }

    static String classifyRpcErrorCode(Throwable t, boolean shizukuRunning, boolean shizukuPermission) {
        if (!shizukuRunning) {
            return "SHIZUKU_UNAVAILABLE";
        }
        if (!shizukuPermission) {
            return "SHIZUKU_PERMISSION_DENIED";
        }
        String msg = t == null || t.getMessage() == null ? "" : t.getMessage();
        if (msg.contains("GENERATION_EPOCH_STALE")) {
            return "USER_TAKEOVER_EPOCH_REVOKED";
        }
        if (msg.contains("Shizuku is not running") || msg.contains("Shizuku service")) {
            return "SHIZUKU_UNAVAILABLE";
        }
        if (msg.contains("permission")) {
            return "SHIZUKU_PERMISSION_DENIED";
        }
        if (msg.contains("Timed out") || msg.contains("timeout")) {
            return "SHIZUKU_BIND_TIMEOUT";
        }
        return "RPC_ERROR";
    }

    /** #150: fetch and verify 256 KiB Binder frames for responses the service chunked. */
    private static String reassembleChunked(IChaosBgService svc, String raw) throws Exception {
        JSONObject head = new JSONObject(raw);
        if (!head.optBoolean("chunked", false)) {
            return raw;
        }
        int id = head.getInt("msg_id");
        int total = head.getInt("total");
        if (total < 1 || total > ShizukuBinderTransport.MAX_FRAMES) {
            throw new IllegalStateException("bad chunk count " + total);
        }
        ShizukuBinderTransport.Reassembler r = new ShizukuBinderTransport.Reassembler(id);
        byte[] payload = null;
        for (int seq = 0; seq < total; seq++) {
            JSONObject c = new JSONObject(svc.executeJson(new JSONObject()
                    .put("cmd", "fetch_chunk").put("msg_id", id).put("seq", seq)
                    .put("client_pid", android.os.Process.myPid()).toString()));
            if (!c.optBoolean("ok", false)) {
                throw new IllegalStateException("chunk fetch failed: " + c.optString("error_code"));
            }
            payload = r.accept(android.util.Base64.decode(c.getString("frame_b64"), android.util.Base64.NO_WRAP));
        }
        if (payload == null) {
            throw new IllegalStateException("incomplete chunked payload");
        }
        return new String(payload, java.nio.charset.StandardCharsets.UTF_8);
    }

    private void recordTrace(String cmd, boolean ok, String errorCode, long startNs) {
        long ms = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        commandTrace.record(cmd, ok, errorCode, ms, System.currentTimeMillis());
    }

    void releaseBackgroundScreensNow() {
        stopCleanupExec.execute(this::stopBgBlocking);
    }

    private void stopBgBlocking() {
        IChaosBgService svc = userService;
        if (svc != null && svc.asBinder().pingBinder()) {
            try {
                svc.executeJson("{\"cmd\":\"stop_bg\"}");
                appendLog("Released all background VirtualDisplays.");
            } catch (Throwable t) {
                appendLog("stop_bg failed: " + t.getMessage());
            }
        }
    }

    void unbindCleanly() {
        try {
            if (isUserServiceBound()) {
                userService.executeJson("{\"cmd\":\"stop_bg\"}");
            }
            Shizuku.unbindUserService(serviceArgs, connection, true);
        } catch (Throwable ignored) {
        } finally {
            userService = null;
            binding = false;
            notifyListeners();
        }
    }

    AuditLogBuffer auditLog() {
        return auditLog;
    }

    void setLogPaused(boolean paused, boolean muteInfo) {
        auditLog.setPaused(paused, muteInfo);
        notifyListeners();
    }

    boolean isLogPaused() {
        return auditLog.isPaused();
    }

    boolean isMuteInfoWhilePaused() {
        return auditLog.isMuteInfoWhilePaused();
    }

    int stagedLogCount() {
        return auditLog.stagedCount();
    }

    long logVisibleRevision() {
        return auditLog.visibleRevision();
    }

    Map<AuditLogBuffer.Category, Integer> logCategoryCounts() {
        return auditLog.categoryCounts();
    }

    void appendLog(String msg) {
        auditLog.append(msg);
        notifyListeners();
    }

    void appendLog(AuditLogBuffer.Category category, AuditLogBuffer.Level level, String msg) {
        auditLog.append(category, level, msg, System.currentTimeMillis());
        notifyListeners();
    }

    void clearLogs() {
        auditLog.clear();
        notifyListeners();
    }

    String snapshotLogs() {
        return snapshotLogs(AuditLogBuffer.Category.ALL);
    }

    String snapshotLogs(AuditLogBuffer.Category filter) {
        String rendered = auditLog.renderFiltered(filter);
        if (rendered.isEmpty()) {
            if (filter == null || filter == AuditLogBuffer.Category.ALL) {
                return "Ready. Grant Shizuku permission, verify Relay URL, and start the Agent Relay.";
            }
            return "No entries in " + filter.name() + " filter.";
        }
        return rendered;
    }

    String snapshotLogsForDiagnosticsBundle() {
        String rendered = auditLog.renderForDiagnosticsBundle();
        return rendered.isEmpty() ? "No audit log entries recorded." : rendered;
    }

    String formatCommandTraceSummary() {
        List<OwnerPolicy.TraceEntry> entries = commandTrace.snapshot();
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
        return LogRedactor.scrub(sb.toString());
    }

    void addListener(StatusListener l) { listeners.addIfAbsent(l); }
    void removeListener(StatusListener l) { listeners.remove(l); }

    private void notifyListeners() {
        mainHandler.post(() -> {
            for (StatusListener l : listeners) {
                try { l.onStateChanged(); } catch (Throwable ignored) {}
            }
        });
    }
}
