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
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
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
    private static final int MAX_LOG_LINES = 100;
    static final long BATCH_LEASE_WATCHDOG_MS = 90_000L;
    private static volatile ShizukuBridgeManager instance;

    interface StatusListener {
        void onStateChanged();
    }

    private final Context appCtx;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final CopyOnWriteArrayList<StatusListener> listeners = new CopyOnWriteArrayList<>();
    private final ArrayDeque<String> logs = new ArrayDeque<>();
    private final Shizuku.UserServiceArgs serviceArgs;
    private final Object takeoverLock = new Object();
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

    void setRelayState(String state) {
        this.relayState = state;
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

    void onUserStopGuide() {
        final long stopEpoch = bumpTakeover();
        clearBatchLeaseState();
        appendLog("USER_STOPPED_GUIDE: generation_epoch=" + stopEpoch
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

    JSONObject executeRpc(JSONObject req) {
        try {
            String cmd = req.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
            String surface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
            boolean isTeardown = isTeardownCmd(cmd, surface);
            final long entryEpoch = enforceEpochOrStopGate(req, isTeardown);
            if ("guide.annotate".equals(cmd) || ("guide".equals(surface) && "annotate".equals(cmd))) {
                return ChaosGuideOverlayManager.get(appCtx).annotate(req, () -> !isBatchCancelled(entryEpoch));
            }
            if ("guide.clear".equals(cmd) || ("guide".equals(surface) && "clear".equals(cmd))) {
                return ChaosGuideOverlayManager.get(appCtx).clear();
            }
            boolean wantsMain = "foreground".equals(surface)
                    || "main".equalsIgnoreCase(req.optString("screen", "background").trim())
                    || req.optInt("display_id", -1) == 0;
            if (wantsMain && !"ping".equals(cmd) && !ChaosConfigStore.get(appCtx).allowMainDisplay()) {
                appendLog("BLOCKED Display-0 request (" + cmd + "): Allow Main Screen is OFF.");
                return new JSONObject()
                        .put("ok", false)
                        .put("error", "Main screen (Display 0) access is locked in ChaosControl settings; use screen='background'.");
            }

            if (!isTeardown && !userStopRequested.get()) {
                touchBatchLease();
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
            String raw = svc.executeJson(req.toString());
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
            appendLog("RPC " + cmd + " -> ok=" + resp.optBoolean("ok", false)
                    + (resp.has("display_id") ? " (display " + resp.optInt("display_id") + ")" : ""));
            return resp;
        } catch (Throwable t) {
            appendLog("RPC error: " + t.getMessage());
            try {
                return new JSONObject().put("ok", false).put("error", t.getMessage());
            } catch (Exception ignored) {
                return new JSONObject();
            }
        }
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

    void appendLog(String msg) {
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date());
        String line = "[" + ts + "] " + msg;
        synchronized (logs) {
            logs.addLast(line);
            while (logs.size() > MAX_LOG_LINES) {
                logs.removeFirst();
            }
        }
        notifyListeners();
    }

    void clearLogs() {
        synchronized (logs) {
            logs.clear();
        }
        notifyListeners();
    }

    String snapshotLogs() {
        List<String> copy;
        synchronized (logs) {
            copy = new ArrayList<>(logs);
        }
        if (copy.isEmpty()) {
            return "Ready. Grant Shizuku permission, verify Relay URL, and start the Gemini Relay.";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < copy.size(); i++) {
            if (i > 0) sb.append('\n');
            sb.append(copy.get(i));
        }
        return sb.toString();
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
