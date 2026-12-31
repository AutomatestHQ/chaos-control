package org.automatest.chaoscontrol;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.AppOpsManager;
import android.app.KeyguardManager;
import android.app.UiAutomation;
import android.content.AttributionSource;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Bitmap;
import android.graphics.Insets;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.RemoteException;
import android.os.SystemClock;
import android.provider.Settings;
import android.system.Os;
import android.text.InputType;
import android.util.Base64;
import android.util.Log;
import android.util.SparseArray;
import android.view.KeyEvent;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.WindowMetrics;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Privileged Shizuku UserService executing as shell (uid 2000).
 * Manages the isolated off-screen VirtualDisplay, ImageReader frame capture,
 * transient per-display UiAutomation accessibility trees, Unicode ACTION_SET_TEXT,
 * and strict argv-array display-scoped input/activity commands.
 */
public final class ChaosBgUserService extends IChaosBgService.Stub {
    public static final int ENGINE_VERSION = 2;
    private static final String TRAMPOLINE_DELIVERED_WARNING =
            "Warning: Activity not started, intent has been delivered to currently running top-most instance";
    private static final long IDLE_RELEASE_MS = 15L * 60L * 1000L;
    private static final int DISPLAY_IME_POLICY_FALLBACK_DISPLAY = 1;
    private static final long CLIENT_WATCHDOG_MS = 5_000L;
    private static final int MAX_PENDING_CHUNKED = 4;
    private static final int DONT_SUPPRESS_A11Y = 1;
    private static final int MAX_TREE_SCAN = 4500;
    private static final int MAX_TREE_DEPTH = 75;

    private static final int VD_FLAG_PUBLIC = 1;
    private static final int VD_FLAG_OWN_CONTENT_ONLY = 1 << 3;
    private static final int VD_FLAG_SUPPORTS_TOUCH = 1 << 6;
    private static final int VD_FLAG_ROTATES_WITH_CONTENT = 1 << 7;
    private static final int VD_FLAG_DESTROY_CONTENT_ON_REMOVAL = 1 << 8;
    private static final int VD_FLAG_TRUSTED = 1 << 10;
    private static final int VD_FLAG_OWN_DISPLAY_GROUP = 1 << 11;
    private static final int VD_FLAG_ALWAYS_UNLOCKED = 1 << 12;
    private static final int VD_FLAG_TOUCH_FEEDBACK_DISABLED = 1 << 13;
    private static final int VD_FLAG_OWN_FOCUS = 1 << 14;
    private static final int VD_FLAG_STEAL_TOP_FOCUS_DISABLED = 1 << 16;

    private static final int DISPLAY_IME_POLICY_LOCAL = 0;
    private static final int DISPLAY_STATE_UNKNOWN = -1;
    private static final int DISPLAY_GROUP_UNKNOWN = -1;
    private static final int DISPLAY_STATE_ON = 2;
    private static final int USER_ACTIVITY_EVENT_TOUCH = 2;
    private static final int MAX_CLICKABLE_ANCESTOR_DEPTH = 12;
    private static final long FORCE_MOVE_SETTLE_POLL_MS = 200L;
    private static final int FORCE_MOVE_SETTLE_ATTEMPTS = 3;
    private static final long SCREENSHOT_WAIT_POLL_MS = 50L;
    private static final int SCREENSHOT_WAIT_ATTEMPTS = 12;
    private static final long FLAG_SECURE_CACHE_TTL_MS = 500L;

    private static final class FlagSecureCacheEntry {
        final boolean secure;
        final long checkedElapsedMs;

        FlagSecureCacheEntry(boolean secure, long checkedElapsedMs) {
            this.secure = secure;
            this.checkedElapsedMs = checkedElapsedMs;
        }
    }

    private final java.util.concurrent.ConcurrentHashMap<Integer, FlagSecureCacheEntry> flagSecureCache =
            new java.util.concurrent.ConcurrentHashMap<>();
    private final AtomicLong flagSecureGeneration = new AtomicLong(0L);

    private static final Pattern SAFE_PKG_OR_COMP = Pattern.compile("^[A-Za-z0-9._]+(/[A-Za-z0-9._$]+)?$");
    private static final Pattern SAFE_URI = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*://[^\\s]+$");
    private static final String OPSTR_READ_CLIPBOARD = "android:read_clipboard";
    private static final String PERM_READ_CLIPBOARD_BG = "android.permission.READ_CLIPBOARD_IN_BACKGROUND";
    static final String CLIPBOARD_ACCESS_REFUSED_REASON =
            "Clipboard read access unavailable or device locked; refusing destructive clipboard overwrite";
    private static final Object CLIPBOARD_LOCK = new Object();

    private static final class ProcResult {
        final int exitCode;
        final boolean timedOut;
        final String output;

        ProcResult(int exitCode, boolean timedOut, String output) {
            this.exitCode = exitCode;
            this.timedOut = timedOut;
            this.output = output;
        }
    }

    private static final class PasteResult {
        final boolean ok;
        final String reason;

        PasteResult(boolean ok, String reason) {
            this.ok = ok;
            this.reason = reason;
        }
    }

    private final Context shellCtx;
    private final Map<Integer, VirtualScreen> screens = new HashMap<>();
    private final AtomicLong cancelGen = new AtomicLong(0L);
    private final OwnerPolicy.CommandTrace commandTrace = new OwnerPolicy.CommandTrace(100);
    private volatile Integer primaryBgDisplayId = null;
    private volatile long lastCommandAt = System.currentTimeMillis();
    private final java.util.concurrent.atomic.AtomicInteger chunkMsgIds = new java.util.concurrent.atomic.AtomicInteger(1);
    private final java.util.LinkedHashMap<Integer, List<byte[]>> pendingChunks = new java.util.LinkedHashMap<>();
    private final VirtualDisplayWatchdog.RolloverTracker rolloverTracker =
            new VirtualDisplayWatchdog.RolloverTracker();
    private final VirtualDisplayWatchdog clientWatchdog = new VirtualDisplayWatchdog(
            ChaosBgUserService::clientAlive, () -> { }, this::releaseDisplaysForIdle);

    private static final String LOG_TAG = "ChaosBgUserService";
    private static final int MAX_CONSUMED_PROJECTION_TOKENS = 256;
    private final Object streamLock = new Object();
    private final Set<String> streamViewers = new LinkedHashSet<>();
    private final LinkedHashSet<String> consumedProjectionTokens = new LinkedHashSet<>();
    private String streamActiveWriter = null;
    private volatile String streamActiveWriterSpki = "";
    private String streamActiveLeaseId = null;
    private long streamActiveLeaseExpiresAtMs = 0L;
    private boolean streamActivePeerCertAuth = false;
    private long streamGenerationEpoch = 1L;
    private int streamTargetFps = 0;

    private static void propagateOwnerPolicy(JSONObject dst, JSONObject src) {
        if (dst == null || src == null) {
            return;
        }
        try {
            if (src.has("owner_allow_main_display")) {
                dst.put("owner_allow_main_display", src.optBoolean("owner_allow_main_display", true));
            }
            if (src.has("owner_paused")) {
                dst.put("owner_paused", src.optBoolean("owner_paused", false));
            }
            if (src.has("owner_blocked_packages") && !src.isNull("owner_blocked_packages")) {
                JSONArray blocked = src.optJSONArray("owner_blocked_packages");
                if (blocked != null) {
                    dst.put("owner_blocked_packages", new JSONArray(blocked.toString()));
                }
            }
        } catch (Exception e) {
            Log.w(LOG_TAG, "propagateOwnerPolicy failed: " + e.getClass().getSimpleName());
        }
    }

    private static boolean hasValidStreamAuth(JSONObject req, long nowMs) {
        if (req == null) {
            return false;
        }
        if (req.optBoolean("peer_stream_auth_verified", false)) {
            return true;
        }
        return hasValidStreamCampaignLease(req.optJSONObject("campaign_lease"), nowMs);
    }

    static boolean hasValidStreamCampaignLease(JSONObject leaseObj, long nowMs) {
        if (leaseObj == null) {
            return false;
        }
        Long maxBudget = SwipeValidator.parseStrictIntegralLongOrNull(leaseObj.opt("max_approval_budget"), false);
        Long consumed = SwipeValidator.parseStrictIntegralLongOrNull(leaseObj.opt("approvals_consumed"), false);
        Long issuedAtMs = SwipeValidator.parseStrictIntegralLongOrNull(leaseObj.opt("issued_at_ms"), false);
        Long expiresAtMs = SwipeValidator.parseStrictIntegralLongOrNull(leaseObj.opt("expires_at_ms"), false);
        Long waveIndex = leaseObj.has("wave_index")
                ? SwipeValidator.parseStrictIntegralLongOrNull(leaseObj.opt("wave_index"), false)
                : Long.valueOf(0L);
        Long maxWaves = leaseObj.has("max_waves")
                ? SwipeValidator.parseStrictIntegralLongOrNull(leaseObj.opt("max_waves"), false)
                : Long.valueOf(16L);
        if (maxBudget == null || consumed == null || issuedAtMs == null || expiresAtMs == null
                || waveIndex == null || maxWaves == null) {
            return false;
        }
        if (waveIndex.longValue() < Integer.MIN_VALUE || waveIndex.longValue() > Integer.MAX_VALUE
                || maxWaves.longValue() < Integer.MIN_VALUE || maxWaves.longValue() > Integer.MAX_VALUE) {
            return false;
        }
        return OwnerPolicy.isValidStreamLeaseFields(
                optNonNullString(leaseObj, "campaign_id"),
                optNonNullString(leaseObj, "plan_digest_sha256"),
                optNonNullString(leaseObj, "steps_sha256"),
                maxBudget.longValue(),
                consumed.longValue(),
                optNonNullString(leaseObj, "mid_run_approval_policy"),
                optNonNullString(leaseObj, "post_run_approval_policy"),
                optNonNullString(leaseObj, "unexpected_policy"),
                issuedAtMs.longValue(),
                expiresAtMs.longValue(),
                ChaosEnvelopeVerifier.MAX_CAMPAIGN_TTL_MS,
                waveIndex.intValue(),
                maxWaves.intValue(),
                nowMs
        );
    }

    public ChaosBgUserService() {
        this(null);
    }

    public ChaosBgUserService(Context ignored) {
        prepareMainLooperIfNeeded();
        Context resolved;
        try {
            resolved = buildShellContext();
        } catch (Throwable t) {
            resolved = ignored;
        }
        this.shellCtx = resolved;
        startIdleDisplayReaper();
        startClientWatchdog();
    }

    // Shizuku UserService runs in a shell process without a framework-prepared main Looper.
    @SuppressWarnings("deprecation")
    private static void prepareMainLooperIfNeeded() {
        if (Looper.getMainLooper() == null) {
            Looper.prepareMainLooper();
        }
    }

    /** #150: client pid liveness via kill(pid, 0); EPERM means alive, ESRCH means gone. */
    static boolean clientAlive(int pid) {
        try {
            Os.kill(pid, 0);
            return true;
        } catch (android.system.ErrnoException e) {
            return e.errno != android.system.OsConstants.ESRCH;
        } catch (Throwable t) {
            return true;
        }
    }

    private void startClientWatchdog() {
        Thread t = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(CLIENT_WATCHDOG_MS);
                } catch (InterruptedException e) {
                    return;
                }
                boolean has;
                synchronized (screens) {
                    has = !screens.isEmpty();
                }
                try {
                    if (clientWatchdog.tick(has)) {
                        cancelGen.incrementAndGet();
                    }
                } catch (Throwable ignored) {
                }
            }
        }, "chaoscontrol-client-watchdog");
        t.setDaemon(true);
        t.start();
    }

    /** #150: >256 KiB responses are framed and fetched chunk by chunk (no TransactionTooLarge). */
    private String maybeChunk(String json) throws Exception {
        byte[] raw = json.getBytes(StandardCharsets.UTF_8);
        if (raw.length <= ShizukuBinderTransport.MAX_DATA_BYTES / 2) {
            return json;
        }
        int id = chunkMsgIds.getAndIncrement();
        List<byte[]> frames = ShizukuBinderTransport.frame(raw, id);
        synchronized (pendingChunks) {
            while (pendingChunks.size() >= MAX_PENDING_CHUNKED) {
                Integer eldest = pendingChunks.keySet().iterator().next();
                pendingChunks.remove(eldest);
            }
            pendingChunks.put(id, frames);
        }
        return new JSONObject()
                .put("ok", true)
                .put("chunked", true)
                .put("msg_id", id)
                .put("total", frames.size())
                .put("bytes", raw.length)
                .toString();
    }

    private String fetchChunk(JSONObject req) throws Exception {
        int id = req.optInt("msg_id", -1);
        int seq = req.optInt("seq", -1);
        byte[] frame = null;
        synchronized (pendingChunks) {
            List<byte[]> frames = pendingChunks.get(id);
            if (frames != null && seq >= 0 && seq < frames.size()) {
                frame = frames.get(seq);
                if (seq == frames.size() - 1) {
                    pendingChunks.remove(id);
                }
            }
        }
        if (frame == null) {
            return new JSONObject().put("ok", false).put("error_code", "CHUNK_UNKNOWN").toString();
        }
        return new JSONObject().put("ok", true).put("msg_id", id).put("seq", seq)
                .put("frame_b64", Base64.encodeToString(frame, Base64.NO_WRAP)).toString();
    }

    @Override
    public void destroy() throws RemoteException {
        cancelGen.incrementAndGet();
        releaseAllDisplays();
        System.exit(0);
    }

    @Override
    public String executeJson(String requestJson) throws RemoteException {
        lastCommandAt = System.currentTimeMillis();
        long startNs = System.nanoTime();
        String cmd = "";
        boolean ok = false;
        String errCode = "";
        try {
            JSONObject req = new JSONObject(requestJson == null || requestJson.isEmpty() ? "{}" : requestJson);
            cmd = req.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
            clientWatchdog.noteClient(req.optInt("client_pid", -1));
            if ("fetch_chunk".equals(cmd)) {
                ok = true;
                return fetchChunk(req);
            }
            JSONObject out = dispatch(cmd, req);
            ok = out.optBoolean("ok", false);
            errCode = out.optString("error_code", "");
            return maybeChunk(out.toString());
        } catch (Throwable t) {
            Throwable root = unwrap(t);
            errCode = root.getClass().getSimpleName();
            try {
                return new JSONObject()
                        .put("ok", false)
                        .put("error", root.getClass().getSimpleName() + ": " + root.getMessage())
                        .toString();
            } catch (Exception e) {
                return "{\"ok\":false,\"error\":\"internal serialization error\"}";
            }
        } finally {
            long durMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
            commandTrace.record(cmd, ok, errCode, durMs, System.currentTimeMillis());
        }
    }

    private JSONObject attachForegroundWakeDiagnostics(JSONObject resp) {
        try {
            int mainState = queryDisplayState(0);
            boolean stateKnown = mainState != DISPLAY_STATE_UNKNOWN;
            if (!resp.has("display_id") || resp.optInt("display_id", 0) == 0) {
                resp.put("display_id", 0);
            }
            resp.put("main_display_state", mainState)
                    .put("display_state_known", stateKnown)
                    .put("execution_surface", "foreground");
        } catch (Exception ignored) {
        }
        return resp;
    }

    private JSONObject dispatch(String cmd, JSONObject req) throws Exception {
        JSONObject resp = dispatchCommand(cmd, req);
        String surface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
        if ("foreground".equals(surface) && resp != null) {
            attachForegroundWakeDiagnostics(resp);
        }
        return resp;
    }

    private JSONObject dispatchCommand(String cmd, JSONObject req) throws Exception {
        OwnerPolicy ownerPolicy = extractOwnerPolicy(req);
        boolean ownerPaused = req.optBoolean("owner_paused", false);
        if (!"ping".equals(cmd) && !"stop_bg".equals(cmd) && !"release".equals(cmd) && !"session.close".equals(cmd)
                && !"device.capabilities".equals(cmd) && !"device.guide".equals(cmd)
                && !"internal.sleep_display_panel".equals(cmd)) {
            boolean isInternalWake = "internal.wake_display_panel".equals(cmd);
            String surface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
            boolean isForegroundSurface = "foreground".equals(surface);
            boolean allowMainDisplay = ownerPolicy.effectiveAllowMainDisplay(true);
            boolean wantsMainCheck = "main".equalsIgnoreCase(req.optString("screen", "background").trim())
                    || isForegroundSurface
                    || req.optInt("display_id", -1) == 0;
            if (!isInternalWake) {
                if (isForegroundSurface) {
                    String fgErr = ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy(
                            "foreground", allowMainDisplay, false);
                    if (fgErr != null) {
                        return errWithCode(cmd, fgErr,
                                "Main screen (Display 0) foreground attach denied by owner policy.");
                    }
                } else if (wantsMainCheck && !allowMainDisplay) {
                    return errWithCode(cmd, "MAIN_DISPLAY_LOCKED",
                            "Main screen (Display 0) access denied by owner policy.");
                }
            }
            if (ownerPaused) {
                String effCmd = policyCommandName(cmd, req);
                OwnerPolicy.Decision pauseDec = ownerPolicy.evaluateStep(
                        effCmd, req.optString("package", "").trim(), null, true);
                if (!pauseDec.allowed) {
                    return errWithCode(cmd, pauseDec.errorCode, pauseDec.reason);
                }
            } else if (!isInternalWake && !ownerPolicy.blockedPackages().isEmpty()) {
                String effCmd = policyCommandName(cmd, req);
                String targetPkg = req.optString("package", "").trim();
                boolean isDeeplinkWithoutExplicitPkg = ("deeplink".equals(effCmd) || "app.deeplink".equals(effCmd))
                        && targetPkg.isEmpty();
                int policyDisplayId = resolveExistingOrDefaultDisplayId(req);
                Set<String> visiblePkgs = queryVisiblePackagesOnDisplay(policyDisplayId);
                if (isForegroundSurface && !"home".equals(effCmd) && !"back".equals(effCmd)) {
                    String fgErr = ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy(
                            "foreground", allowMainDisplay, ownerPolicy.blocksAny(visiblePkgs));
                    if (fgErr != null) {
                        return errWithCode(cmd, fgErr,
                                "Foreground Display-0 attach denied: owner-blocked package visible. "
                                        + MobileCommandHints.blockedPackageHint(targetPkg));
                    }
                }
                OwnerPolicy.Decision dec = ownerPolicy.evaluateStep(
                        effCmd, targetPkg, visiblePkgs, false);
                if (!dec.allowed && !(isDeeplinkWithoutExplicitPkg && "BLOCKED_APP_TARGET".equals(dec.errorCode))) {
                    String msg = dec.reason;
                    if (dec.errorCode != null && dec.errorCode.contains("BLOCKED")) {
                        msg = msg + " " + MobileCommandHints.blockedPackageHint(targetPkg);
                    }
                    return errWithCode(cmd, dec.errorCode, msg);
                }
            }
        }
        String reqScreen = req.optString("screen", "background").trim().toLowerCase(Locale.ROOT);
        String reqSurface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
        int explicitDisplayId = req.optInt("display_id", -1);
        boolean isBgTarget = !"main".equals(reqScreen) && !"foreground".equals(reqSurface) && explicitDisplayId != 0;
        boolean isDeeplinkNonAction = "deeplink".equals(cmd)
                && explicitDisplayId <= 0
                && req.optString("chrome_action", "").trim().isEmpty()
                && !req.optBoolean("reload", false);
        if (isBgTarget && !isDeeplinkNonAction) {
            boolean requestedExists;
            boolean hasAnyBg;
            synchronized (screens) {
                requestedExists = explicitDisplayId > 0 && screens.containsKey(explicitDisplayId);
                hasAnyBg = !screens.isEmpty();
            }
            String lastTarget = rolloverTracker.lastLaunchedTarget();
            boolean lastBlocked = isTargetBlockedByOwner(ownerPolicy, lastTarget);
            boolean autoRelaunch = Boolean.TRUE.equals(req.opt("auto_relaunch"));
            VirtualDisplayWatchdog.RolloverTracker.Evaluation rv = rolloverTracker.evaluateBackgroundAccess(
                    cmd, explicitDisplayId, requestedExists, hasAnyBg, autoRelaunch, lastBlocked);
            if (rv.decision == VirtualDisplayWatchdog.RolloverTracker.Decision.AUTO_RELAUNCH) {
                int relaunchedId = relaunchLastTargetOnNewBgDisplay(req, rv.lastPackage, ownerPolicy);
                if (relaunchedId > 0) {
                    req.put("display_id", relaunchedId);
                } else {
                    String safePkg = (!rv.lastPackage.isEmpty() && !isTargetBlockedByOwner(ownerPolicy, rv.lastPackage))
                            ? rv.lastPackage : "";
                    JSONObject exp = errWithCode(cmd, "DISPLAY_EXPIRED_RELAUNCH_REQUIRED",
                            VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                                    rv.expiredDisplayId, safePkg, true, false, null));
                    if (rv.expiredDisplayId > 0) {
                        exp.put("expired_display_id", rv.expiredDisplayId);
                    }
                    if (!safePkg.isEmpty()) {
                        exp.put("last_package", safePkg);
                    }
                    return exp;
                }
            } else if (rv.decision == VirtualDisplayWatchdog.RolloverTracker.Decision.EXPIRED_RELAUNCH_REQUIRED) {
                String safePkg = (!rv.lastPackage.isEmpty() && !isTargetBlockedByOwner(ownerPolicy, rv.lastPackage))
                        ? rv.lastPackage : "";
                boolean hasActiveSibling = hasAnyBg && explicitDisplayId > 0 && !requestedExists;
                JSONObject exp = errWithCode(cmd, "DISPLAY_EXPIRED_RELAUNCH_REQUIRED",
                        VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                                rv.expiredDisplayId, safePkg, false, hasActiveSibling, null));
                if (rv.expiredDisplayId > 0) {
                    exp.put("expired_display_id", rv.expiredDisplayId);
                }
                if (!safePkg.isEmpty()) {
                    exp.put("last_package", safePkg);
                }
                return exp;
            }
        }
        switch (cmd) {
            case "ping": {
                JSONArray arr = new JSONArray();
                synchronized (screens) {
                    for (VirtualScreen s : screens.values()) {
                        arr.put(s.toStatusJson());
                    }
                }
                int[] mainMetrics = queryDisplayMetrics(0);
                return new JSONObject()
                        .put("ok", true)
                        .put("version", ENGINE_VERSION)
                        .put("uid", Os.getuid())
                        .put("sdk", Build.VERSION.SDK_INT)
                        .put("main_display", new JSONArray().put(mainMetrics[0]).put(mainMetrics[1]).put(mainMetrics[2]))
                        .put("active_bg_display_id", primaryBgDisplayId == null ? JSONObject.NULL : primaryBgDisplayId)
                        .put("screens", arr);
            }

            case "start_bg":
            case "create": {
                VirtualScreen existing = getOrCreatePrimaryBgScreen(req);
                int group = queryDisplayGroup(existing.displayId);
                int mainState = queryDisplayState(0);
                boolean groupKnown = group != DISPLAY_GROUP_UNKNOWN;
                boolean stateKnown = mainState != DISPLAY_STATE_UNKNOWN;
                JSONObject status = existing.toStatusJson()
                        .put("display_group_known", groupKnown)
                        .put("display_state_known", stateKnown)
                        .put("main_display_state", mainState);
                if (!groupKnown || !stateKnown) {
                    status.put("display_state_warning",
                            "Hidden display metadata unavailable (group_known=" + groupKnown + ", state_known=" + stateKnown + ").");
                }
                if (checkDisplayGroup0Awake(group, mainState) != null) {
                    return status
                            .put("ok", false)
                            .put("error_code", "DISPLAY_GROUP_0_ASLEEP")
                            .put("error", "Background display shares display_group 0 while main Display 0 is asleep (state=" + mainState + ").");
                }
                rolloverTracker.onDisplayCreated(existing.displayId);
                return status.put("ok", true);
            }

            case "stop_bg":
            case "release": {
                cancelGen.incrementAndGet();
                rolloverTracker.onExplicitStop();
                int releasedCount = releaseAllDisplays();
                return new JSONObject().put("ok", true).put("released_count", releasedCount);
            }

            case "internal.wake_display_panel": {
                int before = queryDisplayState(0);
                boolean woke = false;
                if (before != DISPLAY_STATE_ON) {
                    execProcessResult(Arrays.asList("/system/bin/input", "keyevent", "224"), 2_000L);
                    long deadline = System.currentTimeMillis() + 2_500L;
                    int cur = queryDisplayState(0);
                    while (cur != DISPLAY_STATE_ON && System.currentTimeMillis() < deadline) {
                        try {
                            Thread.sleep(50L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                        cur = queryDisplayState(0);
                    }
                    woke = (cur == DISPLAY_STATE_ON);
                    return new JSONObject()
                            .put("ok", woke)
                            .put("main_display_state", cur)
                            .put("woke", woke);
                }
                return new JSONObject()
                        .put("ok", true)
                        .put("main_display_state", before)
                        .put("woke", false);
            }

            case "internal.sleep_display_panel": {
                int before = queryDisplayState(0);
                if (before == DISPLAY_STATE_ON) {
                    execProcessResult(Arrays.asList("/system/bin/input", "keyevent", "223"), 2_000L);
                    try {
                        Thread.sleep(150L);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                    }
                }
                int after = queryDisplayState(0);
                return new JSONObject()
                        .put("ok", after != DISPLAY_STATE_ON)
                        .put("main_display_state", after);
            }

            case "launch": {
                int displayId = resolveTargetDisplayId(req);
                boolean forceMove = req.optBoolean("force_move", false);
                String target = req.getString("package").trim();
                if (!SAFE_PKG_OR_COMP.matcher(target).matches()) {
                    return err("Invalid package or component name: " + target);
                }
                String pkgOnly = target.contains("/") ? target.substring(0, target.indexOf('/')) : target;
                int launchGroup = DISPLAY_GROUP_UNKNOWN;
                int launchMainState = DISPLAY_STATE_UNKNOWN;
                if (displayId != 0) {
                    launchGroup = queryDisplayGroup(displayId);
                    launchMainState = queryDisplayState(0);
                    if (checkDisplayGroup0Awake(launchGroup, launchMainState) != null) {
                        return errWithCode(cmd, "DISPLAY_GROUP_0_ASLEEP",
                                "Background display " + displayId + " shares display_group 0 while main Display 0 is asleep (state=" + launchMainState + ").")
                                .put("display_id", displayId)
                                .put("display_group", launchGroup)
                                .put("display_group_known", launchGroup != DISPLAY_GROUP_UNKNOWN)
                                .put("main_display_state", launchMainState)
                                .put("display_state_known", launchMainState != DISPLAY_STATE_UNKNOWN);
                    }
                }
                if (displayId != 0 && !forceMove) {
                    String fg0 = queryForegroundPackageOnDisplay(0);
                    if (pkgOnly.equals(fg0)) {
                        return errWithCode(cmd, "ACTIVE_ON_MAIN_DISPLAY",
                                "App '" + pkgOnly + "' is currently open on your main screen (Display 0). "
                                        + "Pass force_move=true or switch away on Display 0 so your active session is not interrupted.");
                    }
                }
                String component = target.contains("/") ? target : resolveLauncherComponent(pkgOnly);
                pulseIfManaged(displayId);
                List<String> argv = Arrays.asList(
                        "/system/bin/am", "start", "--display", String.valueOf(displayId), "-n", component);
                String out = execProcess(argv, 10_000L);
                boolean launchErrored = out.contains("Error:") || out.contains("Error type") || out.contains("Exception");
                boolean sawWarning = !launchErrored && out.contains(TRAMPOLINE_DELIVERED_WARNING);
                Boolean hasWindowOnTarget = Boolean.TRUE;
                if (!launchErrored && displayId != 0 && forceMove && !sawWarning) {
                    hasWindowOnTarget = waitForPackageWindowOnDisplay(displayId, pkgOnly, FORCE_MOVE_SETTLE_ATTEMPTS, FORCE_MOVE_SETTLE_POLL_MS);
                }
                boolean trampolineRecovered = false;
                String recoveryMethod = "none";
                if (!launchErrored && displayId != 0 && (sawWarning || (forceMove && !Boolean.TRUE.equals(hasWindowOnTarget)))) {
                    if (hasWindowOnTarget == null) {
                        return errWithCode(cmd, "UIA_QUERY_UNAVAILABLE",
                                "Refused destructive force-stop for '" + pkgOnly + "' because target display window check failed.")
                                .put("display_id", displayId)
                                .put("component", component)
                                .put("trampoline_recovered", false)
                                .put("recovery_method", "skipped_query_unavailable");
                    }
                    String fg0Now = queryForegroundPackageOnDisplay(0);
                    if (fg0Now == null) {
                        return errWithCode(cmd, "UIA_QUERY_UNAVAILABLE",
                                "Refused destructive force-stop for '" + pkgOnly + "' because Display 0 foreground check failed.")
                                .put("display_id", displayId)
                                .put("component", component)
                                .put("trampoline_recovered", false)
                                .put("recovery_method", "skipped_query_unavailable");
                    }
                    boolean fgOnMain = pkgOnly.equals(fg0Now);
                    if (!shouldAttemptForceMoveRecovery(displayId, forceMove, sawWarning, Boolean.TRUE.equals(hasWindowOnTarget), fgOnMain)) {
                        if (fgOnMain) {
                            return errWithCode(cmd, "ACTIVE_ON_MAIN_DISPLAY",
                                    "Refused destructive force-stop for '" + pkgOnly + "' because it is actively foregrounded on Display 0.")
                                    .put("display_id", displayId)
                                    .put("component", component)
                                    .put("trampoline_recovered", false)
                                    .put("recovery_method", "refused_foreground_on_display_0");
                        }
                    } else {
                        recoveryMethod = sawWarning ? "warning_triggered" : "missing_target_window";
                        boolean multiTaskFallback = req.optBoolean("multi_task_fallback", false);
                        execProcess(Arrays.asList("/system/bin/am", "force-stop", pkgOnly), 6_000L);
                        List<String> recArgv = new ArrayList<>(Arrays.asList(
                                "/system/bin/am", "start", "-S", "--display", String.valueOf(displayId)));
                        if (multiTaskFallback) {
                            recArgv.add("--activity-multiple-task");
                        }
                        recArgv.add("-n");
                        recArgv.add(component);
                        out = execProcess(recArgv, 10_000L);
                        boolean recoveryLaunchErrored = out.contains("Error:") || out.contains("Error type") || out.contains("Exception");
                        Boolean postRecoveryWindow = recoveryLaunchErrored
                                ? Boolean.FALSE
                                : waitForPackageWindowOnDisplay(displayId, pkgOnly, FORCE_MOVE_SETTLE_ATTEMPTS, FORCE_MOVE_SETTLE_POLL_MS);
                        trampolineRecovered = isPostRecoveryConfirmed(!recoveryLaunchErrored, postRecoveryWindow);
                        if (!trampolineRecovered) {
                            String failCode;
                            String failMsg;
                            if (recoveryLaunchErrored) {
                                failCode = "TRAMPOLINE_RECOVERY_FAILED";
                                failMsg = "Recovery launch failed for '" + pkgOnly + "' on display " + displayId + ".";
                            } else if (postRecoveryWindow == null) {
                                recoveryMethod = "recovery_query_unavailable";
                                failCode = "UIA_QUERY_UNAVAILABLE";
                                failMsg = "Post-recovery window check unavailable for '" + pkgOnly + "' on display " + displayId + ".";
                            } else {
                                recoveryMethod = "recovery_window_missing";
                                failCode = "TRAMPOLINE_RECOVERY_FAILED";
                                failMsg = "App '" + pkgOnly + "' window was not confirmed on display " + displayId + " after recovery.";
                            }
                            return errWithCode(cmd, failCode, failMsg)
                                    .put("display_id", displayId)
                                    .put("component", component)
                                    .put("trampoline_recovered", false)
                                    .put("recovery_method", recoveryMethod)
                                    .put("stdout", out.trim());
                        }
                    }
                }
                boolean launchGroupKnown = launchGroup != DISPLAY_GROUP_UNKNOWN;
                boolean launchStateKnown = launchMainState != DISPLAY_STATE_UNKNOWN;
                boolean launchOk = !out.contains("Error:") && !out.contains("Error type") && !out.contains("Exception");
                if (displayId != 0 && launchOk) {
                    rolloverTracker.onBackgroundLaunched(displayId, target);
                }
                JSONObject launchResp = new JSONObject()
                        .put("ok", launchOk)
                        .put("display_id", displayId)
                        .put("display_group", launchGroup)
                        .put("display_group_known", launchGroupKnown)
                        .put("main_display_state", launchMainState)
                        .put("display_state_known", launchStateKnown)
                        .put("component", component)
                        .put("trampoline_recovered", trampolineRecovered)
                        .put("recovery_method", recoveryMethod)
                        .put("stdout", out.trim());
                if (displayId != 0 && (!launchGroupKnown || !launchStateKnown)) {
                    launchResp.put("display_state_warning",
                            "Hidden display metadata unavailable (group_known=" + launchGroupKnown
                                    + ", state_known=" + launchStateKnown + ").");
                }
                return launchResp;
            }

            case "deeplink": {
                int displayId = resolveTargetDisplayId(req);
                String chromeAction = req.optString("chrome_action", "").trim().toLowerCase(Locale.ROOT);
                boolean reloadOnly = req.optBoolean("reload", false) || "reload".equals(chromeAction);
                if (reloadOnly || !chromeAction.isEmpty()) {
                    if (!ownerPolicy.blockedPackages().isEmpty()) {
                        Set<String> visPkgs = queryVisiblePackagesOnDisplay(displayId);
                        if (visPkgs == null || visPkgs.isEmpty() || ownerPolicy.blocksAny(visPkgs)) {
                            return errWithCode(cmd, "BLOCKED_APP_TARGET",
                                    "Chrome VD action denied while owner-blocked or unknown package is visible. "
                                            + MobileCommandHints.blockedPackageHint(""));
                        }
                    }
                    String fgPkg = queryForegroundPackageOnDisplay(displayId);
                    if (!ChromeVirtualDisplayHelper.isChromePackage(fgPkg)) {
                        return errWithCode(cmd, "CHROME_NOT_FOREGROUND",
                                "Chrome VD action requires Chrome in foreground on display " + displayId);
                    }
                    if (reloadOnly) {
                        pulseIfManaged(displayId);
                        boolean okReload = injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_F5, 0);
                        if (!okReload) {
                            return errWithCode(cmd, "KEY_INJECT_FAILED", "Failed to dispatch F5 reload on display " + displayId);
                        }
                        return attachPostStateIfRequested(
                                new JSONObject()
                                        .put("ok", true)
                                        .put("cmd", cmd)
                                        .put("display_id", displayId)
                                        .put("chrome_action", "reload")
                                        .put("reused_active_tab", true),
                                req, displayId, ownerPolicy);
                    }
                    JSONObject actRes = executeChromeVirtualDisplayAction(displayId, chromeAction);
                    return attachPostStateIfRequested(actRes, req, displayId, ownerPolicy);
                }
                String uri = req.getString("uri").trim();
                if (isForbiddenDeeplinkScheme(uri)) {
                    return errWithCode(cmd, "DEEPLINK_SCHEME_FORBIDDEN",
                            "Deeplink scheme is forbidden (intent:// and android-app:// trampolines are blocked).");
                }
                if (!SAFE_URI.matcher(uri).matches()) {
                    return err("Rejected unsafe URI format.");
                }
                String pkg = req.optString("package", "").trim();
                if (!pkg.isEmpty() && !SAFE_PKG_OR_COMP.matcher(pkg).matches()) {
                    return err("Invalid package filter: " + pkg);
                }
                String pinnedPkg = "";
                if (!ownerPolicy.blockedPackages().isEmpty()) {
                    if (!pkg.isEmpty()) {
                        OwnerPolicy.Decision pkgDec = ownerPolicy.evaluateStep("deeplink", pkg, null, false);
                        if (!pkgDec.allowed) {
                            return errWithCode(cmd, pkgDec.errorCode,
                                    pkgDec.reason + " " + MobileCommandHints.blockedPackageHint(pkg));
                        }
                    }
                    Set<String> resolved = resolveIntentPackages(uri, pkg);
                    if (resolved == null || (pkg.isEmpty() && resolved.isEmpty())) {
                        return errWithCode(cmd, "BLOCKED_APP_TARGET",
                                "Unable to resolve deeplink target packages under owner policy. "
                                        + MobileCommandHints.blockedPackageHint(pkg));
                    }
                    for (String rPkg : resolved) {
                        if (ownerPolicy.blocksAny(Collections.singletonList(rPkg))) {
                            return errWithCode(cmd, "BLOCKED_APP_TARGET",
                                    "Deeplink target resolves to owner-blocked package: " + rPkg + ". "
                                            + MobileCommandHints.blockedPackageHint(rPkg));
                        }
                    }
                    if (pkg.isEmpty() && resolved.size() == 1) {
                        pinnedPkg = resolved.iterator().next();
                    }
                }
                boolean reuseActiveTab = req.optBoolean("reuse_active_tab", false)
                        || req.optBoolean("in_tab", false);
                boolean inTabAddressBar = req.optBoolean("in_tab_address_bar", false);
                if (reuseActiveTab && ChromeVirtualDisplayHelper.isHttpOrHttpsUri(uri)
                        && (pkg.isEmpty() || ChromeVirtualDisplayHelper.isChromePackage(pkg))) {
                    String fgPkg = queryForegroundPackageOnDisplay(displayId);
                    if (inTabAddressBar && ChromeVirtualDisplayHelper.isChromePackage(fgPkg)) {
                        pulseIfManaged(displayId);
                        if (navigateActiveChromeTabViaAddressBar(displayId, uri, ownerPolicy)) {
                            return attachPostStateIfRequested(
                                    new JSONObject()
                                            .put("ok", true)
                                            .put("cmd", cmd)
                                            .put("display_id", displayId)
                                            .put("reused_active_tab", true)
                                            .put("method", "address_bar"),
                                    req, displayId, ownerPolicy);
                        }
                    }
                }
                List<String> argv = new ArrayList<>(Arrays.asList(
                        "/system/bin/am", "start", "--display", String.valueOf(displayId),
                        "-a", "android.intent.action.VIEW", "-d", uri));
                if (reuseActiveTab && ChromeVirtualDisplayHelper.isHttpOrHttpsUri(uri)) {
                    argv.add("--es");
                    argv.add(ChromeVirtualDisplayHelper.EXTRA_APPLICATION_ID);
                    argv.add(ChromeVirtualDisplayHelper.CHROME_VD_APPLICATION_ID);
                }
                if (!pkg.isEmpty()) {
                    argv.add(pkg.contains("/") ? "-n" : "-p");
                    argv.add(pkg);
                } else if (!pinnedPkg.isEmpty()) {
                    argv.add("-p");
                    argv.add(pinnedPkg);
                }
                pulseIfManaged(displayId);
                ProcResult pr = execProcessResult(argv, 10_000L);
                String out = pr.output;
                boolean deeplinkOk = !pr.timedOut && pr.exitCode == 0
                        && !out.contains("Error:") && !out.contains("Exception");
                if (displayId != 0 && deeplinkOk) {
                    rolloverTracker.onBackgroundDeeplinked(displayId, !pkg.isEmpty() ? pkg : pinnedPkg);
                }
                return new JSONObject()
                        .put("ok", deeplinkOk)
                        .put("display_id", displayId)
                        .put("reused_active_tab", reuseActiveTab && ChromeVirtualDisplayHelper.isHttpOrHttpsUri(uri))
                        .put("stdout", out.trim());
            }

            case "tree": {
                int displayId = resolveTargetDisplayId(req);
                pulseIfManaged(displayId);
                int maxNodes = Math.max(10, Math.min(250, req.optInt("max_nodes", 80)));
                String coordSpace;
                try {
                    coordSpace = parseCoordSpaceOrThrow(req);
                } catch (IllegalArgumentException iae) {
                    return errWithCode(cmd, "INVALID_COORD_SPACE", iae.getMessage());
                }
                int[] metrics = queryDisplayMetrics(displayId);
                int settleRetryMs = Math.max(0, Math.min(350, req.optInt("settle_retry_ms", 0)));
                JSONObject tree = buildCompactTree(displayId, maxNodes, null, coordSpace);
                if (settleRetryMs > 0) {
                    for (int attempt = 0; attempt < 2 && tree.optInt("total_xml_nodes", 0) == 0; attempt++) {
                        try {
                            Thread.sleep(settleRetryMs);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                        tree = buildCompactTree(displayId, maxNodes, null, coordSpace);
                    }
                }
                tree.put("ok", true);
                tree.put("display_id", displayId);
                tree.put("viewport", new JSONArray().put(metrics[0]).put(metrics[1]));
                return tree;
            }

            case "tap":
            case "ui.tap": {
                int displayId = resolveTargetDisplayId(req);
                String coordSpace;
                try {
                    coordSpace = parseCoordSpaceOrThrow(req);
                } catch (IllegalArgumentException iae) {
                    return errWithCode(cmd, "INVALID_COORD_SPACE", iae.getMessage());
                }
                int x;
                int y;
                try {
                    int[] metrics = "px".equals(coordSpace) ? null : queryDisplayMetrics(displayId);
                    x = resolveCoordPx(req.opt("x"), coordSpace, metrics == null ? 0 : metrics[0], metrics == null ? 160 : metrics[2], "x");
                    y = resolveCoordPx(req.opt("y"), coordSpace, metrics == null ? 0 : metrics[1], metrics == null ? 160 : metrics[2], "y");
                } catch (IllegalArgumentException iae) {
                    return errWithCode(cmd, "COORD_INVALID", iae.getMessage());
                }
                boolean insetSafe = req.optBoolean("inset_safe", false) || req.optBoolean("toolbar_safe", false);
                boolean insetClamped = false;
                int requestedY = y;
                if (insetSafe) {
                    int[] insetMetrics = queryDisplayMetrics(displayId);
                    int bottomInset = queryBottomGestureInsetPx(displayId, insetMetrics[2]);
                    int safetyMargin = ChromeVirtualDisplayHelper.defaultSafetyMarginPx(insetMetrics[2]);
                    int clampedY = ChromeVirtualDisplayHelper.clampInsetSafeY(
                            y, insetMetrics[1], bottomInset, 0, safetyMargin);
                    if (clampedY != y) {
                        insetClamped = true;
                        y = clampedY;
                    }
                }
                boolean doubleTap = req.optBoolean("double", false);
                long longPressMs = 0L;
                if (req.has("long_press_ms")) {
                    Long parsed = SwipeValidator.parseStrictIntegralLongOrNull(req.opt("long_press_ms"), false);
                    if (parsed == null || parsed < 0L || parsed > 5000L) {
                        return errWithCode(cmd, "INVALID_LONG_PRESS", "long_press_ms must be an integer in [0, 5000].");
                    }
                    longPressMs = parsed;
                }
                A11yClickResult a11yRes = null;
                if (doubleTap) {
                    execTap(displayId, x, y);
                    Thread.sleep(80L);
                    execTap(displayId, x, y);
                } else if (longPressMs > 0L) {
                    execSwipe(displayId, x, y, x, y, (int) Math.max(100L, longPressMs));
                } else if (req.optBoolean("prefer_a11y_click", false)) {
                    a11yRes = tryA11yClickWithAncestorDetailed(displayId, x, y, MAX_CLICKABLE_ANCESTOR_DEPTH);
                    if (!a11yRes.clicked) {
                        execTap(displayId, x, y);
                    }
                } else {
                    execTap(displayId, x, y);
                }
                JSONObject resp = new JSONObject()
                        .put("ok", true)
                        .put("display_id", displayId)
                        .put("tap", new JSONArray().put(x).put(y))
                        .put("double", doubleTap)
                        .put("long_press_ms", longPressMs)
                        .put("inset_clamped", insetClamped);
                if (a11yRes != null) {
                    resp.put("a11y_clicked", a11yRes.clicked);
                    if (!a11yRes.clicked) {
                        resp.put("a11y_fallback_reason", a11yRes.fallbackReason);
                    }
                }
                if (insetClamped) {
                    resp.put("clamped_from_y", requestedY);
                }
                return attachPostStateIfRequested(resp, req, displayId, ownerPolicy);
            }

            case "swipe":
            case "ui.swipe": {
                int displayId = resolveTargetDisplayId(req);
                String coordSpace;
                try {
                    coordSpace = parseCoordSpaceOrThrow(req);
                } catch (IllegalArgumentException iae) {
                    return errWithCode(cmd, "INVALID_COORD_SPACE", iae.getMessage());
                }
                int x1;
                int y1;
                int x2;
                int y2;
                try {
                    int[] metrics = "px".equals(coordSpace) ? null : queryDisplayMetrics(displayId);
                    int w = metrics == null ? 0 : metrics[0];
                    int h = metrics == null ? 0 : metrics[1];
                    int dpi = metrics == null ? 160 : metrics[2];
                    x1 = resolveCoordPx(req.opt("x1"), coordSpace, w, dpi, "x1");
                    y1 = resolveCoordPx(req.opt("y1"), coordSpace, h, dpi, "y1");
                    x2 = resolveCoordPx(req.opt("x2"), coordSpace, w, dpi, "x2");
                    y2 = resolveCoordPx(req.opt("y2"), coordSpace, h, dpi, "y2");
                } catch (IllegalArgumentException iae) {
                    return errWithCode(cmd, "COORD_INVALID", iae.getMessage());
                }
                boolean isDrag = "drag".equalsIgnoreCase(req.optString("gesture", ""));
                int dur;
                if (isDrag) {
                    Long dragDur = req.has("duration_ms")
                            ? SwipeValidator.parseStrictIntegralLongOrNull(req.opt("duration_ms"), false)
                            : Long.valueOf(300L);
                    if (dragDur == null || dragDur < SwipeValidator.MIN_SCROLL_SWIPE_DURATION_MS || dragDur > 5000L) {
                        return errWithCode(cmd, "PAYLOAD_INVALID", "ui.drag duration_ms must be an integer in [180, 5000]");
                    }
                    String dragErr = validateDragDistancePx(x1, y1, x2, y2, dragDur);
                    if (dragErr != null) {
                        return errWithCode(cmd, "PAYLOAD_INVALID", dragErr);
                    }
                    dur = dragDur.intValue();
                } else {
                    dur = Math.max(50, Math.min(5000, req.optInt("duration_ms", 300)));
                }
                execSwipe(displayId, x1, y1, x2, y2, dur);
                return attachPostStateIfRequested(
                        new JSONObject().put("ok", true).put("display_id", displayId), req, displayId, ownerPolicy);
            }

            case "clipboard.set": {
                if (!req.has("text") || !(req.opt("text") instanceof String)) {
                    return errWithCode(cmd, "PAYLOAD_INVALID", "clipboard.set requires string 'text'.");
                }
                if (!ownerPolicy.blockedPackages().isEmpty()) {
                    Set<String> mainVis = queryVisiblePackagesOnDisplay(0);
                    if (mainVis == null || ownerPolicy.blocksAny(mainVis)) {
                        return errWithCode(cmd, "BLOCKED_APP_VISIBLE",
                                "clipboard.set denied while owner-blocked or unknown app is visible on Display 0. "
                                        + MobileCommandHints.blockedPackageHint(""));
                    }
                }
                String text = req.getString("text");
                if (text.length() > ShaftMcpMobileAdapter.MAX_CLIPBOARD_TEXT_LENGTH) {
                    return errWithCode(cmd, "PAYLOAD_INVALID",
                            "clipboard.set payload exceeds max length " + ShaftMcpMobileAdapter.MAX_CLIPBOARD_TEXT_LENGTH);
                }
                byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
                String sha256Hex = sha256HexUtf8(utf8);
                String expectedSha = req.optString("expected_sha256", "").trim().toLowerCase(Locale.ROOT);
                if (!expectedSha.isEmpty() && !expectedSha.equals(sha256Hex)) {
                    return errWithCode(cmd, "CLIPBOARD_DIGEST_MISMATCH",
                            "clipboard.set expected_sha256 does not match payload UTF-8 SHA-256.");
                }
                boolean sensitive = req.optBoolean("sensitive", false) || TextInsertPolicy.containsSensitive(text);
                boolean verify = req.optBoolean("verify", true);
                return setClipboardPayloadSafe(text, utf8.length, sha256Hex, sensitive, verify);
            }

            case "type":
            case "replace_text":
            case "ui.paste_text": {
                int displayId = resolveTargetDisplayId(req);
                pulseIfManaged(displayId);
                String text = req.getString("text");
                if ("ui.paste_text".equals(cmd) && text.length() > ShaftMcpMobileAdapter.MAX_PASTE_TEXT_LENGTH) {
                    return errWithCode(cmd, "PAYLOAD_INVALID",
                            "ui.paste_text payload exceeds max length " + ShaftMcpMobileAdapter.MAX_PASTE_TEXT_LENGTH);
                }
                String expectedSha = req.optString("expected_sha256", "").trim().toLowerCase(Locale.ROOT);
                if (!expectedSha.isEmpty()) {
                    String actualSha = sha256HexUtf8(text.getBytes(StandardCharsets.UTF_8));
                    if (!expectedSha.equals(actualSha)) {
                        return errWithCode(cmd, "CLIPBOARD_DIGEST_MISMATCH",
                                "ui.paste_text expected_sha256 does not match payload UTF-8 SHA-256.");
                    }
                }
                boolean replaceAll = "replace_text".equals(cmd)
                        || req.optBoolean("replace_existing", false)
                        || req.optBoolean("clear_first", false)
                        || req.optBoolean("select_all_and_paste", false)
                        || req.optBoolean("select_all", false);
                boolean preferPaste = "ui.paste_text".equals(cmd);
                boolean fallbackKeyPaste = preferPaste && req.optBoolean("fallback_key_paste", true);
                boolean preserveClipboard = req.optBoolean("preserve_clipboard", true);
                boolean allowBlindWebViewReplace = req.optBoolean("allow_blind_webview_replace", false);
                boolean submit = req.optBoolean("press_enter", false) || req.optBoolean("submit", false);
                String focusResourceId = req.optString("resource_id", "").trim();
                boolean autoFocusSingle = req.optBoolean("auto_focus_single_editable", false);
                JSONArray focusXy = req.optJSONArray("focus_xy");
                boolean selectAllFallback = req.optBoolean("select_all_fallback", false);
                JSONObject res = injectFocusedUnicodeText(
                        displayId, text, replaceAll, preferPaste, fallbackKeyPaste, preserveClipboard, submit,
                        focusResourceId, autoFocusSingle, focusXy, ownerPolicy, allowBlindWebViewReplace);
                if (!res.optBoolean("ok", false) && selectAllFallback && replaceAll) {
                    String errCode = res.optString("error_code", "");
                    String reason = res.optString("reason", "").toLowerCase(Locale.ROOT);
                    boolean blockedBySensitivity = reason.contains("sensitive") || reason.contains("password");
                    if (!blockedBySensitivity && !"BLOCKED_APP_VISIBLE".equals(errCode)
                            && !"DEVICE_LOCKED".equals(errCode)) {
                        JSONObject fallbackRes = tryCtrlASelectAllFallback(displayId, ownerPolicy, text, submit, cmd);
                        if (fallbackRes != null) {
                            res = fallbackRes;
                        }
                    }
                }
                return attachPostStateIfRequested(res, req, displayId, ownerPolicy);
            }

            case "key": {
                int displayId = resolveTargetDisplayId(req);
                Long parsedDelay = req.has("repeat_delay_ms")
                        ? SwipeValidator.parseStrictIntegralLongOrNull(req.opt("repeat_delay_ms"), false)
                        : Long.valueOf(15L);
                if (parsedDelay == null || parsedDelay < 0L || parsedDelay > 250L) {
                    return errWithCode(cmd, "PAYLOAD_INVALID", "key repeat_delay_ms must be an integer in [0, 250]");
                }
                int delayMs = parsedDelay.intValue();
                boolean forbidRootBack = req.optBoolean("forbid_root_back", false);
                final long keyDeadlineMs = SystemClock.uptimeMillis() + 14_000L;
                JSONArray sequence = req.optJSONArray("sequence");
                if (sequence != null) {
                    if (sequence.length() == 0 || sequence.length() > ShaftMcpMobileAdapter.MAX_KEY_SEQUENCE_STEPS) {
                        return errWithCode(cmd, "PAYLOAD_INVALID",
                                "key sequence length must be in [1, " + ShaftMcpMobileAdapter.MAX_KEY_SEQUENCE_STEPS + "]");
                    }
                    // Pre-validate every step before dispatching step 0 (atomic validation).
                    List<int[]> plan = new ArrayList<>(sequence.length());
                    int totalPlanned = 0;
                    for (int i = 0; i < sequence.length(); i++) {
                        JSONObject item = sequence.optJSONObject(i);
                        if (item == null) {
                            return errWithCode(cmd, "PAYLOAD_INVALID", "key sequence[" + i + "] must be a JSON object");
                        }
                        Long parsedRep = item.has("repeat")
                                ? SwipeValidator.parseStrictIntegralLongOrNull(item.opt("repeat"), false)
                                : Long.valueOf(1L);
                        if (parsedRep == null || parsedRep < 1L || parsedRep > ShaftMcpMobileAdapter.MAX_KEY_REPEAT
                                || totalPlanned + parsedRep > ShaftMcpMobileAdapter.MAX_KEY_REPEAT) {
                            return errWithCode(cmd, "PAYLOAD_INVALID",
                                    "Total key strokes exceed cap " + ShaftMcpMobileAdapter.MAX_KEY_REPEAT);
                        }
                        boolean itemSelAll = item.optBoolean("select_all", false);
                        String itemKcVal = optNonNullString(item, "keycode");
                        String rawKey = itemSelAll
                                ? "SELECT_ALL"
                                : (!itemKcVal.isEmpty() ? itemKcVal : optNonNullString(item, "key")).toUpperCase(Locale.ROOT);
                        if (rawKey.isEmpty()) {
                            return errWithCode(cmd, "MISSING_FIELD", "key sequence[" + i + "] missing required field 'keycode'.")
                                    .put("missing_field", "keycode");
                        }
                        String code = "SELECT_ALL".equals(rawKey)
                                ? String.valueOf(KeyEvent.KEYCODE_A)
                                : mapKeyCode(rawKey);
                        if (displayId != 0 && "3".equals(code)) {
                            return err("HOME has no launcher on an isolated background VirtualDisplay; use launch <package>.");
                        }
                        boolean itemForbidBack = forbidRootBack || item.optBoolean("forbid_root_back", false);
                        if ("4".equals(code) && itemForbidBack && isRootActivityOnDisplay(displayId)) {
                            return err("ROOT_BACK_FORBIDDEN: BACK rejected at root activity on display " + displayId);
                        }
                        int metaState = parseKeyModifiersMetaState(item, itemSelAll || "SELECT_ALL".equals(rawKey));
                        plan.add(new int[]{Integer.parseInt(code), metaState, parsedRep.intValue(), itemForbidBack ? 1 : 0});
                        totalPlanned += parsedRep.intValue();
                    }
                    if ((long) Math.max(0, totalPlanned - 1) * delayMs > 8_000L) {
                        return errWithCode(cmd, "PAYLOAD_INVALID",
                                "Planned key sequence delay exceeds 8000ms budget.");
                    }
                    pulseIfManaged(displayId);
                    int totalDispatched = 0;
                    for (int i = 0; i < plan.size(); i++) {
                        int[] entry = plan.get(i);
                        for (int r = 0; r < entry[2]; r++) {
                            if (SystemClock.uptimeMillis() > keyDeadlineMs) {
                                return errWithCode(cmd, "KEY_BUDGET_TIMEOUT",
                                        "Key sequence exceeded 14s wall-clock budget at sequence[" + i + "]");
                            }
                            if (entry[0] == 4 && entry[3] == 1 && isRootActivityOnDisplay(displayId)) {
                                return err("ROOT_BACK_FORBIDDEN: BACK rejected at root activity on display " + displayId);
                            }
                            if (!injectKeyWithModifiers(displayId, entry[0], entry[1])) {
                                return errWithCode(cmd, "KEY_INJECT_FAILED",
                                        "Key injection failed at sequence[" + i + "] on display " + displayId);
                            }
                            totalDispatched++;
                            if (delayMs > 0 && r + 1 < entry[2]) {
                                Thread.sleep(delayMs);
                            }
                        }
                        if (delayMs > 0 && i + 1 < plan.size()) {
                            Thread.sleep(delayMs);
                        }
                    }
                    return attachPostStateIfRequested(
                            new JSONObject()
                                    .put("ok", true)
                                    .put("display_id", displayId)
                                    .put("sequence_steps", plan.size())
                                    .put("strokes_dispatched", totalDispatched),
                            req, displayId, ownerPolicy);
                }
                Long parsedRepeat = req.has("repeat")
                        ? SwipeValidator.parseStrictIntegralLongOrNull(req.opt("repeat"), false)
                        : Long.valueOf(1L);
                if (parsedRepeat == null || parsedRepeat < 1L || parsedRepeat > ShaftMcpMobileAdapter.MAX_KEY_REPEAT) {
                    return errWithCode(cmd, "PAYLOAD_INVALID",
                            "key repeat must be in [1, " + ShaftMcpMobileAdapter.MAX_KEY_REPEAT + "]");
                }
                int repeat = parsedRepeat.intValue();
                if ((long) Math.max(0, repeat - 1) * delayMs > 8_000L) {
                    return errWithCode(cmd, "PAYLOAD_INVALID", "Planned key repeat delay exceeds 8000ms budget.");
                }
                boolean selectAll = req.optBoolean("select_all", false);
                String topKcVal = optNonNullString(req, "keycode");
                String rawKey = selectAll
                        ? "SELECT_ALL"
                        : (!topKcVal.isEmpty() ? topKcVal : optNonNullString(req, "key")).toUpperCase(Locale.ROOT);
                if (rawKey.isEmpty()) {
                    return errWithCode(cmd, "MISSING_FIELD", "key requires 'keycode' (or 'select_all': true).")
                            .put("missing_field", "keycode");
                }
                String code = "SELECT_ALL".equals(rawKey) ? String.valueOf(KeyEvent.KEYCODE_A) : mapKeyCode(rawKey);
                if (displayId != 0 && "3".equals(code)) {
                    return err("HOME has no launcher on an isolated background VirtualDisplay; use launch <package>.");
                }
                int metaState = parseKeyModifiersMetaState(req, selectAll || "SELECT_ALL".equals(rawKey));
                int keyCodeInt = Integer.parseInt(code);
                pulseIfManaged(displayId);
                for (int r = 0; r < repeat; r++) {
                    if (SystemClock.uptimeMillis() > keyDeadlineMs) {
                        return errWithCode(cmd, "KEY_BUDGET_TIMEOUT", "Key repeat exceeded 14s wall-clock budget.");
                    }
                    if (keyCodeInt == 4 && forbidRootBack && isRootActivityOnDisplay(displayId)) {
                        return err("ROOT_BACK_FORBIDDEN: BACK rejected at root activity on display " + displayId);
                    }
                    if (!injectKeyWithModifiers(displayId, keyCodeInt, metaState)) {
                        return errWithCode(cmd, "KEY_INJECT_FAILED", "Key injection failed on display " + displayId);
                    }
                    if (delayMs > 0 && r + 1 < repeat) {
                        Thread.sleep(delayMs);
                    }
                }
                return attachPostStateIfRequested(
                        new JSONObject()
                                .put("ok", true)
                                .put("display_id", displayId)
                                .put("keycode", code)
                                .put("meta_state", metaState)
                                .put("repeat", repeat),
                        req, displayId, ownerPolicy);
            }

            case "screenshot": {
                int displayId = resolveTargetDisplayId(req);
                if (displayId == 0) {
                    if (!ownerPolicy.effectiveAllowMainDisplay(true)) {
                        return errWithCode(cmd, "MAIN_DISPLAY_LOCKED",
                                "Main display (Display 0) capture is disabled. Enable Allow Main Screen in ChaosControl Settings.");
                    }
                    if (isDisplayFlagSecure(0)) {
                        return errWithCode(cmd, "FLAG_SECURE_BLOCKED",
                                "Display 0 has an active FLAG_SECURE window; capture blocked for privacy.");
                    }
                    int mainState = queryDisplayState(0);
                    if (mainState != DISPLAY_STATE_UNKNOWN && mainState != DISPLAY_STATE_ON) {
                        return errWithCode(cmd, "DISPLAY_GROUP_0_ASLEEP",
                                "Main Display 0 is asleep (state=" + mainState + "); wake display before capturing.")
                                .put("display_id", 0)
                                .put("main_display_state", mainState)
                                .put("display_state_known", true);
                    }
                    int maxShort = req.optInt("max_short", 768);
                    int maxLong = req.optInt("max_long", 1568);
                    int quality = req.optInt("quality", 80);
                    return captureMainDisplayJpegJson(maxShort, maxLong, quality)
                            .put("display_id", 0)
                            .put("main_display_state", mainState)
                            .put("display_state_known", mainState != DISPLAY_STATE_UNKNOWN)
                            .put("capture_backend", "uid2000_display0_screencap");
                }
                VirtualScreen s;
                synchronized (screens) {
                    s = screens.get(displayId);
                }
                if (s == null) {
                    return err("Background display " + displayId + " is not active.");
                }
                int group = queryDisplayGroup(displayId);
                int mainState = queryDisplayState(0);
                boolean groupKnown = group != DISPLAY_GROUP_UNKNOWN;
                boolean stateKnown = mainState != DISPLAY_STATE_UNKNOWN;
                if (checkDisplayGroup0Awake(group, mainState) != null) {
                    return errWithCode(cmd, "DISPLAY_GROUP_0_ASLEEP",
                            "Background display " + displayId + " shares display_group 0 while main Display 0 is asleep (state=" + mainState + ").")
                            .put("display_id", displayId)
                            .put("display_group", group)
                            .put("display_group_known", groupKnown)
                            .put("main_display_state", mainState)
                            .put("display_state_known", stateKnown);
                }
                pulseIfManaged(displayId);
                int maxShort = req.optInt("max_short", 768);
                int maxLong = req.optInt("max_long", 1568);
                int quality = req.optInt("quality", 80);
                try {
                    JSONObject shot = s.captureJpegJson(maxShort, maxLong, quality)
                            .put("ok", true)
                            .put("display_group", group)
                            .put("display_group_known", groupKnown)
                            .put("main_display_state", mainState)
                            .put("display_state_known", stateKnown);
                    if (!groupKnown || !stateKnown) {
                        shot.put("display_state_warning",
                                "Hidden display metadata unavailable (group_known=" + groupKnown + ", state_known=" + stateKnown + ").");
                    }
                    return shot;
                } catch (DisplayGroup0AsleepException asleep) {
                    return errWithCode(cmd, "DISPLAY_GROUP_0_ASLEEP", asleep.getMessage())
                            .put("display_id", displayId)
                            .put("display_group", 0)
                            .put("display_group_known", true)
                            .put("main_display_state", asleep.mainDisplayState)
                            .put("display_state_known", true);
                } catch (NoFrameRenderedException noFrame) {
                    boolean stillRegistered;
                    boolean hasOtherBg = false;
                    synchronized (screens) {
                        stillRegistered = screens.get(displayId) == s;
                        for (Integer id : screens.keySet()) {
                            if (id != null && id != displayId) {
                                hasOtherBg = true;
                                break;
                            }
                        }
                    }
                    if (stillRegistered && !rolloverTracker.isIdleExpired()) {
                        if (rolloverTracker.hasLaunchedOnDisplay(displayId)) {
                            return errWithCode(cmd, "NO_FRAME_RENDERED_YET", noFrame.getMessage())
                                    .put("display_id", noFrame.displayId);
                        }
                        return errWithCode(cmd, "DISPLAY_EXPIRED_RELAUNCH_REQUIRED",
                                "No frame rendered on background display " + noFrame.displayId
                                        + " yet; launch an app with cmd='launch' before continuing.")
                                .put("display_id", noFrame.displayId);
                    }
                    int expId = rolloverTracker.lastExpiredDisplayId();
                    String lastPkg = rolloverTracker.lastLaunchedTarget();
                    String safePkg = (!lastPkg.isEmpty() && !isTargetBlockedByOwner(ownerPolicy, lastPkg))
                            ? lastPkg : "";
                    JSONObject exp = errWithCode(cmd, "DISPLAY_EXPIRED_RELAUNCH_REQUIRED",
                            VirtualDisplayWatchdog.RolloverTracker.formatRecoveryMessage(
                                    expId > 0 ? expId : noFrame.displayId,
                                    safePkg,
                                    false,
                                    hasOtherBg,
                                    noFrame.getMessage()))
                            .put("display_id", noFrame.displayId);
                    if (expId > 0) {
                        exp.put("expired_display_id", expId);
                    }
                    if (!safePkg.isEmpty()) {
                        exp.put("last_package", safePkg);
                    }
                    return exp;
                } catch (SecurityException se) {
                    return errWithCode(cmd, "IMAGE_READER_EMPTY_OR_SECURE",
                            "ImageReader capture blocked or empty (possibly FLAG_SECURE): " + se.getMessage())
                            .put("display_id", displayId);
                }
            }

            case "ui.assert_header": {
                int displayId = resolveTargetDisplayId(req);
                String expected = req.optString("expect_header", req.optString("text", "")).trim();
                boolean requireChange = req.optBoolean("require_change", false);
                String baselineSig = req.optString("baseline_signature", "").trim();
                JSONObject tree = buildCompactTree(displayId, 60);
                String curSig = tree.optString("tree_signature", "");
                boolean changed = !baselineSig.isEmpty() && !curSig.isEmpty() && !baselineSig.equals(curSig);
                if (requireChange && (baselineSig.isEmpty() || !changed)) {
                    return new JSONObject()
                            .put("ok", false)
                            .put("cmd", cmd)
                            .put("display_id", displayId)
                            .put("matched", false)
                            .put("changed", changed)
                            .put("tree_signature", curSig)
                            .put("error_code", "STALE_TREE_UNCHANGED")
                            .put("error", "Tree signature did not change relative to baseline_signature.");
                }
                JSONArray nodes = tree.optJSONArray("nodes");
                boolean matched = false;
                if (nodes != null && !expected.isEmpty()) {
                    for (int i = 0; i < nodes.length(); i++) {
                        JSONObject n = nodes.optJSONObject(i);
                        if (n != null && (n.optString("text", "").contains(expected) || n.optString("desc", "").contains(expected))) {
                            matched = true;
                            break;
                        }
                    }
                }
                return new JSONObject()
                        .put("ok", matched)
                        .put("cmd", cmd)
                        .put("display_id", displayId)
                        .put("matched", matched)
                        .put("changed", changed)
                        .put("tree_signature", curSig);
            }

            case "ui.wait_tree_settle": {
                int displayId = resolveTargetDisplayId(req);
                int pollMs = Math.max(50, Math.min(250, req.optInt("poll_ms", 100)));
                long firstChangeMs = Math.max(50L, Math.min(2500L, req.optLong("first_change_ms", AndroidTreeCompact.FIRST_CHANGE_MS)));
                long quietMs = Math.max(50L, Math.min(2500L, req.optLong("quiet_ms", AndroidTreeCompact.QUIET_MS)));
                long capMs = Math.max(quietMs, Math.min(5000L, req.optLong("cap_ms", AndroidTreeCompact.CAP_MS)));
                long startMs = SystemClock.elapsedRealtime();
                String baselineSig = req.optString("baseline_signature", "").trim();
                JSONObject firstTree = buildCompactTree(displayId, 60);
                String initialSig = baselineSig.isEmpty() ? firstTree.optString("tree_signature", "") : baselineSig;
                AndroidTreeCompact.QuietWindowTracker tracker =
                        new AndroidTreeCompact.QuietWindowTracker(initialSig, startMs, firstChangeMs, quietMs, capMs);
                AndroidTreeCompact.QuietWindowStatus status =
                        tracker.update(firstTree.optString("tree_signature", ""), startMs);
                while (!status.done) {
                    Thread.sleep(pollMs);
                    JSONObject curr = buildCompactTree(displayId, 60);
                    status = tracker.update(curr.optString("tree_signature", ""), SystemClock.elapsedRealtime());
                }
                JSONObject settledOut = new JSONObject()
                        .put("ok", true)
                        .put("cmd", cmd)
                        .put("display_id", displayId)
                        .put("settled", status.settled)
                        .put("changed", status.changed)
                        .put("reason", status.reason)
                        .put("elapsed_ms", status.elapsedMs)
                        .put("baseline_signature", initialSig)
                        .put("tree_signature", status.signature);
                JSONObject lastTree = buildCompactTree(displayId, 60);
                if (AndroidTreeCompact.animationLeashStuck(lastTree.toString(), status.elapsedMs)) {
                    settledOut.put("ok", false)
                            .put("settled", false)
                            .put("leash_stuck", true)
                            .put("error_code", AndroidTreeCompact.ANIMATION_LEASH_STUCK);
                }
                return settledOut;
            }

            case "ui.scroll_until_visible": {
                final long startCancelGen = cancelGen.get();
                final String selText, selTarget, selDesc, selResId, selRef, direction;
                final Set<String> excludedPkgs;
                try {
                    selText = optStrictString(req, "text");
                    selTarget = optStrictString(req, "target");
                    selDesc = optStrictString(req, "content_desc");
                    selResId = optStrictString(req, "resource_id");
                    selRef = optStrictString(req, "node_ref");
                    String rawDir = optStrictString(req, "direction").trim().toLowerCase(Locale.ROOT);
                    direction = rawDir.isEmpty() ? "down" : rawDir;
                    excludedPkgs = ownerPolicy.effectiveExcludedPackages(extractExcludedPackages(req));
                } catch (IllegalArgumentException iae) {
                    String msg = String.valueOf(iae.getMessage());
                    String code = msg.startsWith("EXCLUDE_PACKAGES_INVALID") ? "EXCLUDE_PACKAGES_INVALID" : "INVALID_SELECTOR";
                    return errWithCode(cmd, code, msg);
                }
                if (!"down".equals(direction) && !"up".equals(direction)
                        && !"left".equals(direction) && !"right".equals(direction)) {
                    return err("Invalid scroll direction: " + direction);
                }
                if (!hasSelector(selText, selTarget, selDesc, selResId, selRef)) {
                    return errWithCode(cmd, "INVALID_SELECTOR", "Missing target selector for ui.scroll_until_visible.");
                }
                if (cancelGen.get() != startCancelGen) {
                    return scrollCancelledResult(cmd, req.optInt("display_id", -1), 0);
                }
                int displayId = resolveTargetDisplayId(req);
                int maxScrolls = Math.max(1, Math.min(12, req.optInt("max_scrolls", 6)));
                int maxNodes = Math.max(10, Math.min(250, req.optInt("max_nodes", 80)));
                int settleMs = Math.max(100, Math.min(1000, req.optInt("settle_ms", 250)));
                int[] metrics = queryDisplayMetrics(displayId);
                final int[] swipe;
                try {
                    swipe = computeScrollSwipe(metrics[0], metrics[1], direction, req.optInt("duration_ms", 300));
                } catch (IllegalArgumentException iae) {
                    return err(iae.getMessage());
                }
                if (cancelGen.get() != startCancelGen) {
                    return scrollCancelledResult(cmd, displayId, 0);
                }
                List<Map<String, Object>> nodes = querySafeNodes(displayId, maxNodes, excludedPkgs);
                Map<String, Object> matched = refineSpatialMatch(req, nodes, findMatchingNode(nodes, selText, selTarget, selDesc, selResId, selRef), false);
                if (cancelGen.get() != startCancelGen) {
                    return scrollCancelledResult(cmd, displayId, 0);
                }
                if (matched != null) {
                    return new JSONObject()
                            .put("ok", true)
                            .put("cmd", cmd)
                            .put("display_id", displayId)
                            .put("found", true)
                            .put("scrolls_performed", 0)
                            .put("matched_node", nodeMapToJson(matched));
                }
                for (int k = 1; k <= maxScrolls; k++) {
                    if (cancelGen.get() != startCancelGen) {
                        return scrollCancelledResult(cmd, displayId, k - 1);
                    }
                    execSwipe(displayId, swipe[0], swipe[1], swipe[2], swipe[3], swipe[4]);
                    if (sleepUntilCancelled(startCancelGen, settleMs) || cancelGen.get() != startCancelGen) {
                        return scrollCancelledResult(cmd, displayId, k);
                    }
                    nodes = querySafeNodes(displayId, maxNodes, excludedPkgs);
                    matched = refineSpatialMatch(req, nodes, findMatchingNode(nodes, selText, selTarget, selDesc, selResId, selRef), false);
                    if (cancelGen.get() != startCancelGen) {
                        return scrollCancelledResult(cmd, displayId, k);
                    }
                    if (matched != null) {
                        return new JSONObject()
                                .put("ok", true)
                                .put("cmd", cmd)
                                .put("display_id", displayId)
                                .put("found", true)
                                .put("scrolls_performed", k)
                                .put("matched_node", nodeMapToJson(matched));
                    }
                }
                return new JSONObject()
                        .put("ok", false)
                        .put("cmd", cmd)
                        .put("display_id", displayId)
                        .put("found", false)
                        .put("scrolls_performed", maxScrolls)
                        .put("error_code", "ELEMENT_NOT_FOUND")
                        .put("error", "Target element not found after " + maxScrolls + " scrolls.");
            }

            case "ui.if_present_tap": {
                final String selText, selTarget, selDesc, selResId, selRef;
                final boolean exactMatch;
                final Set<String> excludedPkgs;
                try {
                    selText = optStrictString(req, "text");
                    selTarget = optStrictString(req, "target");
                    selDesc = optStrictString(req, "content_desc");
                    selResId = optStrictString(req, "resource_id");
                    selRef = optStrictString(req, "node_ref");
                    exactMatch = req.optBoolean("exact", false);
                    excludedPkgs = ownerPolicy.effectiveExcludedPackages(extractExcludedPackages(req));
                } catch (IllegalArgumentException iae) {
                    String msg = String.valueOf(iae.getMessage());
                    String code = msg.startsWith("EXCLUDE_PACKAGES_INVALID") ? "EXCLUDE_PACKAGES_INVALID" : "INVALID_SELECTOR";
                    return errWithCode(cmd, code, msg);
                }
                if (!hasSelector(selText, selTarget, selDesc, selResId, selRef)) {
                    return errWithCode(cmd, "INVALID_SELECTOR", "Missing target selector for ui.if_present_tap.");
                }
                int displayId = resolveTargetDisplayId(req);
                int maxNodes = Math.max(10, Math.min(250, req.optInt("max_nodes", 80)));
                List<Map<String, Object>> nodes = querySafeNodes(displayId, maxNodes, excludedPkgs);
                Map<String, Object> matched = refineSpatialMatch(req, nodes, findMatchingNode(nodes, selText, selTarget, selDesc, selResId, selRef, true, exactMatch), true);
                int[] center = matched == null ? null : extractCenterFromBounds(matched);
                if (matched == null || center == null) {
                    return new JSONObject()
                            .put("ok", true)
                            .put("cmd", cmd)
                            .put("display_id", displayId)
                            .put("present", false)
                            .put("tapped", false)
                            .put("skipped", true);
                }
                execTap(displayId, center[0], center[1]);
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", cmd)
                        .put("display_id", displayId)
                        .put("present", true)
                        .put("tapped", true)
                        .put("x", center[0])
                        .put("y", center[1])
                        .put("matched_node", nodeMapToJson(matched));
            }

            case "ui.rehydrate_observation": {
                String spillSha = req.optString("spill_sha256", "").trim();
                if (!spillSha.matches("^[0-9a-f]{64}$")) {
                    return errWithCode(cmd, "INVALID_SPILL_ID", "spill_sha256 must be 64 lowercase hex chars");
                }
                return errWithCode(cmd, "SPILL_EVICTED", "No local spill entry on device for " + spillSha);
            }

            case "ui.observe_state": {
                long tStart = System.nanoTime();
                final Set<String> excludedPkgs;
                try {
                    excludedPkgs = ownerPolicy.effectiveExcludedPackages(extractExcludedPackages(req));
                } catch (IllegalArgumentException iae) {
                    return errWithCode(cmd, "EXCLUDE_PACKAGES_INVALID", String.valueOf(iae.getMessage()));
                }
                int displayId = resolveTargetDisplayId(req);
                pulseIfManaged(displayId);
                long tA11y0 = System.nanoTime();
                String[] fgOut = {""};
                JSONObject rawTree = buildCompactTree(displayId, Math.max(10, Math.min(250, req.optInt("max_nodes", 80))), fgOut);
                long a11yMs = (System.nanoTime() - tA11y0) / 1_000_000L;

                long tMask0 = System.nanoTime();
                JSONObject tree = new JSONObject(ShaftMcpMobileAdapter.redactSensitiveNodes(rawTree.toString()));
                List<Map<String, Object>> currentNodes = jsonArrayToNodeMaps(tree.optJSONArray("nodes"));
                List<Map<String, Object>> effectiveCurr = excludedPkgs.isEmpty()
                        ? currentNodes
                        : maskExcludedOrUnknownPackages(currentNodes, excludedPkgs);
                if (!excludedPkgs.isEmpty()) {
                    tree.put("nodes", nodeMapsToJsonArray(effectiveCurr));
                    tree.put("returned_nodes", effectiveCurr.size());
                }
                JSONArray prevArr = req.optJSONArray("prev_nodes");
                if (prevArr != null) {
                    JSONArray redactedPrev = new JSONArray(ShaftMcpMobileAdapter.redactSensitiveNodes(prevArr.toString()));
                    List<Map<String, Object>> prevNodes = jsonArrayToNodeMaps(redactedPrev);
                    List<Map<String, Object>> effectivePrev = excludedPkgs.isEmpty()
                            ? prevNodes
                            : maskExcludedOrUnknownPackages(prevNodes, excludedPkgs);
                    List<Map<String, Object>> changed = ShaftMcpMobileAdapter.computeChangedNodes(effectivePrev, effectiveCurr);
                    tree.put("changed_nodes", nodeMapsToJsonArray(changed));
                }
                if (!excludedPkgs.isEmpty()) {
                    JSONArray rawSom = req.optJSONArray("som_nodes");
                    List<Map<String, Object>> somSource = rawSom != null
                            ? jsonArrayToNodeMaps(new JSONArray(ShaftMcpMobileAdapter.redactSensitiveNodes(rawSom.toString())))
                            : currentNodes;
                    List<Map<String, Object>> maskedBoxes = maskExcludedOrUnknownPackages(somSource, excludedPkgs);
                    int maskedCount = 0;
                    for (Map<String, Object> b : maskedBoxes) {
                        if (Boolean.TRUE.equals(b.get("masked"))) {
                            maskedCount++;
                        }
                    }
                    tree.put("som_masked", new JSONObject()
                            .put("boxes", nodeMapsToJsonArray(maskedBoxes))
                            .put("masked_count", maskedCount)
                            .put("exclude_packages", new JSONArray(excludedPkgs)));
                }
                long maskMs = (System.nanoTime() - tMask0) / 1_000_000L;
                String fgPkg = fgOut[0] == null ? "" : fgOut[0];
                String normFg = ShaftMcpMobileAdapter.normalizePackageToken(fgPkg);
                String reportedFg = excludedPkgs.isEmpty()
                        ? fgPkg
                        : (normFg.isEmpty()
                                ? "[UNKNOWN_PACKAGE]"
                                : ((excludedPkgs.contains(normFg) || excludedPkgs.contains(safeTrim(fgPkg))) ? "[MASKED_PACKAGE]" : fgPkg));
                JSONObject devState = new JSONObject()
                        .put("display_id", displayId)
                        .put("foreground_package", reportedFg)
                        .put("sdk", Build.VERSION.SDK_INT);
                long totalMs = (System.nanoTime() - tStart) / 1_000_000L;
                JSONObject clocks = new JSONObject()
                        .put("dispatch_ms", 0)
                        .put("binder_ms", 0)
                        .put("a11y_ms", a11yMs)
                        .put("capture_ms", 0)
                        .put("mask_ms", maskMs)
                        .put("total_ms", totalMs);
                return tree.put("ok", true).put("cmd", cmd).put("device_state", devState).put("clocks_ms", clocks);
            }

            case "device.capabilities": {
                JSONArray allowedArr = new JSONArray();
                java.util.List<String> sortedAllowed = new java.util.ArrayList<>(ChaosEnvelopeVerifier.ALLOWED_V3_MOBILE_COMMANDS);
                java.util.Collections.sort(sortedAllowed);
                for (String c : sortedAllowed) {
                    allowedArr.put(c);
                }
                JSONArray roArr = new JSONArray();
                java.util.List<String> sortedRo = new java.util.ArrayList<>(ChaosEnvelopeVerifier.PHASE0_READONLY_OPS);
                java.util.Collections.sort(sortedRo);
                for (String c : sortedRo) {
                    roArr.put(c);
                }
                JSONObject approvalContract = new JSONObject()
                        .put("adr", "ADR-005")
                        .put("execution_lease_adr", "ADR-003")
                        .put("max_approvals", ChaosEnvelopeVerifier.MAX_APPROVALS)
                        .put("max_discovery_gate_approvals", ChaosEnvelopeVerifier.MAX_DISCOVERY_GATE_APPROVALS)
                        .put("max_execution_gate_approvals", ChaosEnvelopeVerifier.MAX_EXECUTION_GATE_APPROVALS)
                        .put("total_campaign_approvals_max", ChaosEnvelopeVerifier.TOTAL_CAMPAIGN_APPROVALS_MAX)
                        .put("mid_run_approvals_allowed", ChaosEnvelopeVerifier.MID_RUN_APPROVALS_ALLOWED)
                        .put("post_run_approvals_allowed", ChaosEnvelopeVerifier.POST_RUN_APPROVALS_ALLOWED)
                        .put("unexpected_policy", "SKIP_AND_DEFER_TO_END_REPORT");
                JSONObject caps = new JSONObject()
                        .put("schema", "chaos-device-capabilities/v1")
                        .put("slot", "mobile")
                        .put("platform", "android")
                        .put("version", ENGINE_VERSION)
                        .put("sdk", Build.VERSION.SDK_INT)
                        .put("driver", "shizuku-virtual-display")
                        .put("coord_spaces", new JSONArray().put("px").put("dp").put("norm1000"))
                        .put("execution_surfaces", new JSONArray().put("background").put("foreground").put("guide"))
                        .put("capabilities", new JSONArray()
                                .put("android-ui")
                                .put("virtual-display")
                                .put("deeplink")
                                .put("shaft-mcp-mobile")
                                .put("clipboard-set")
                                .put("key-modifiers-repeat")
                                .put("chrome-vd-helpers"))
                        .put("keep_screen_awake_during_session",
                                req.optBoolean("keep_screen_awake_during_session",
                                        ScreenWakeHoldPolicy.DEFAULT_KEEP_SCREEN_AWAKE))
                        .put("wake_screen_for_active_session_and_restore",
                                req.optBoolean("wake_screen_for_active_session_and_restore",
                                        ScreenWakeHoldPolicy.DEFAULT_WAKE_SCREEN_FOR_SESSION))
                        .put("woke_display_for_session", req.optBoolean("woke_display_for_session", false))
                        .put("screen_wake_hold_active", req.optBoolean("screen_wake_hold_active", false))
                        .put("allowed_commands", allowedArr)
                        .put("readonly_commands", roArr)
                        .put("approval_contract", approvalContract)
                        .put("app_functions_note",
                                "API 31-35 uses Shizuku/a11y core; API 36+ androidx.appfunctions is additive evaluation only.");
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", cmd)
                        .put("capabilities", caps);
            }

            case "device.guide": {
                java.util.List<String> sortedRo = new java.util.ArrayList<>(ChaosEnvelopeVerifier.PHASE0_READONLY_OPS);
                java.util.Collections.sort(sortedRo);
                StringBuilder md = new StringBuilder();
                md.append("# ChaosControl Device Guide (`mobile` / `android`)\n\n");
                md.append("- **Engine Version:** `").append(ENGINE_VERSION).append("`\n");
                md.append("- **Android SDK:** `").append(Build.VERSION.SDK_INT).append("`\n");
                md.append("- **Driver:** `shizuku-virtual-display`\n");
                md.append("- **Coord spaces:** `px, dp, norm1000` (`norm1000` bounds: `0..1000`)\n");
                md.append("- **Execution surfaces:** `background, foreground, guide`\n\n");
                md.append("## ADR-005 Two-Gate Approval Contract\n\n");
                md.append("- Gate 1 (Discovery): `MAX_DISCOVERY_GATE_APPROVALS = ")
                        .append(ChaosEnvelopeVerifier.MAX_DISCOVERY_GATE_APPROVALS).append("`\n");
                md.append("- Gate 2 (Execution): `MAX_EXECUTION_GATE_APPROVALS = ")
                        .append(ChaosEnvelopeVerifier.MAX_EXECUTION_GATE_APPROVALS)
                        .append("` (`MAX_APPROVALS = ").append(ChaosEnvelopeVerifier.MAX_APPROVALS)
                        .append("` lease cap)\n");
                md.append("- Total campaign cap: `TOTAL_CAMPAIGN_APPROVALS_MAX = ")
                        .append(ChaosEnvelopeVerifier.TOTAL_CAMPAIGN_APPROVALS_MAX).append("`\n");
                md.append("- Mid-run / post-run prompts: `")
                        .append(ChaosEnvelopeVerifier.MID_RUN_APPROVALS_ALLOWED).append("` / `")
                        .append(ChaosEnvelopeVerifier.POST_RUN_APPROVALS_ALLOWED).append("`\n");
                md.append("- Unexpected drift policy: `SKIP_AND_DEFER_TO_END_REPORT`\n\n");
                md.append("## Safe Read-Only Commands (Phase 0)\n\n");
                for (int i = 0; i < sortedRo.size(); i++) {
                    if (i > 0) md.append(", ");
                    md.append("`").append(sortedRo.get(i)).append("`");
                }
                md.append("\n\n## Notes\n\n");
                md.append("- API 31-35 uses Shizuku/a11y core; API 36+ androidx.appfunctions is additive evaluation only.\n");
                md.append("- Mutating commands require a signed `CampaignApprovalLease`; unleased mutations fail closed with `UNLEASED_MUTATION_FORBIDDEN`.\n");
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", cmd)
                        .put("format", "markdown")
                        .put("guide_markdown", md.toString());
            }

            case "stream.start": {
                String viewerId = req.optString("viewer_device_id", req.optString("src_device_id", "")).trim();
                if (viewerId.isEmpty()) {
                    return errWithCode(cmd, "INVALID_VIEWER_ID", "Non-empty viewer_device_id required");
                }
                boolean reqCtrl = req.optBoolean("request_control", true);
                boolean peerAuthVerified = req.optBoolean("peer_stream_auth_verified", false);
                long nowMs = System.currentTimeMillis();
                String leaseId = null;
                long leaseExpiresAtMs = 0L;
                if (reqCtrl) {
                    if (!peerAuthVerified) {
                        JSONObject leaseObj = req.optJSONObject("campaign_lease");
                        if (!hasValidStreamCampaignLease(leaseObj, nowMs)) {
                            return errWithCode(cmd, "UNLEASED_MUTATION_FORBIDDEN",
                                    "stream.start with request_control=true requires valid unexpired CampaignApprovalLease or PeerStreamCapabilityCert");
                        }
                        leaseId = optNonNullString(leaseObj, "campaign_id").trim();
                        leaseExpiresAtMs = SwipeValidator.parseStrictIntegralLongOrNull(leaseObj.opt("expires_at_ms"), false);
                    }
                }
                int reqFps = req.optInt("requested_fps", 30);
                if (!((reqFps >= 1 && reqFps <= 30) || reqFps == 60 || reqFps == 90 || reqFps == 120)) {
                    return errWithCode(cmd, "ERR_UNSUPPORTED_FPS", "Unsupported FPS tier: " + reqFps);
                }
                String projToken = req.optString("projection_token_id", "").trim();
                String reqWriterSpki = optNonNullString(req, "peer_stream_viewer_spki_sha256").trim().toLowerCase(Locale.ROOT);
                synchronized (streamLock) {
                    if (!projToken.isEmpty() && Build.VERSION.SDK_INT >= 34) {
                        if (consumedProjectionTokens.contains(projToken)) {
                            return errWithCode(cmd, "ERR_SINGLE_USE_PROJECTION_TOKEN_REUSED",
                                    "Android 14+ forbids reusing a MediaProjection consent token");
                        }
                        if (consumedProjectionTokens.size() >= MAX_CONSUMED_PROJECTION_TOKENS) {
                            java.util.Iterator<String> it = consumedProjectionTokens.iterator();
                            if (it.hasNext()) {
                                it.next();
                                it.remove();
                            }
                        }
                        consumedProjectionTokens.add(projToken);
                    }
                    if (reqCtrl && streamActiveWriter != null && !streamActiveWriter.equals(viewerId)) {
                        return errWithCode(cmd, "ERR_CONTROL_LOCK_HELD",
                                "Control lock currently held by " + streamActiveWriter);
                    }
                    if (reqCtrl && streamActiveWriter != null && streamActiveWriter.equals(viewerId)
                            && !streamActiveWriterSpki.isEmpty()
                            && !MessageDigest.isEqual(
                                    streamActiveWriterSpki.getBytes(StandardCharsets.UTF_8),
                                    reqWriterSpki.getBytes(StandardCharsets.UTF_8))) {
                        return errWithCode(cmd, "ERR_CONTROL_LOCK_HELD",
                                "Control lock SPKI mismatch for active writer");
                    }
                    streamViewers.add(viewerId);
                    if (reqCtrl) {
                        streamActiveWriter = viewerId;
                        streamActiveWriterSpki = reqWriterSpki;
                        streamActiveLeaseId = leaseId;
                        streamActiveLeaseExpiresAtMs = leaseExpiresAtMs;
                        streamActivePeerCertAuth = peerAuthVerified;
                    }
                    streamTargetFps = reqFps;
                    return new JSONObject()
                            .put("ok", true)
                            .put("cmd", cmd)
                            .put("state", "STREAMING_ZERO_BFRAME")
                            .put("target_fps", streamTargetFps)
                            .put("viewers_count", streamViewers.size())
                            .put("active_writer_device_id", streamActiveWriter == null ? JSONObject.NULL : streamActiveWriter)
                            .put("generation_epoch", streamGenerationEpoch)
                            .put("auth_mode", peerAuthVerified ? "peer_stream_cert" : (leaseId != null ? "campaign_lease" : "observer"))
                            .put("capture_backend", projToken.isEmpty() ? "uid2000_virtual_display" : "media_projection_single_use");
                }
            }

            case "stream.stop": {
                String viewerId = req.optString("viewer_device_id", req.optString("src_device_id", "")).trim();
                boolean takeover = req.optBoolean("takeover", false);
                boolean remoteOrigin = req.optBoolean("remote_origin", false);
                boolean localHostOrigin = req.optBoolean("local_host_origin", false) && !remoteOrigin;
                long nowMs = System.currentTimeMillis();
                boolean peerAuthVerified = req.optBoolean("peer_stream_auth_verified", false);
                String reqWriterSpki = optNonNullString(req, "peer_stream_viewer_spki_sha256").trim().toLowerCase(Locale.ROOT);
                JSONObject leaseObj = req.optJSONObject("campaign_lease");
                String reqLeaseId = hasValidStreamCampaignLease(leaseObj, nowMs)
                        ? optNonNullString(leaseObj, "campaign_id").trim()
                        : "";
                synchronized (streamLock) {
                    boolean hasValidAuth = hasValidStreamAuth(req, nowMs);
                    boolean matchingActiveLease = streamActiveLeaseId != null && !streamActiveLeaseId.isEmpty()
                            && streamActiveLeaseId.equals(reqLeaseId) && nowMs <= streamActiveLeaseExpiresAtMs;
                    boolean spkiMatches = streamActiveWriterSpki.isEmpty()
                            || MessageDigest.isEqual(
                                    streamActiveWriterSpki.getBytes(StandardCharsets.UTF_8),
                                    reqWriterSpki.getBytes(StandardCharsets.UTF_8));
                    boolean matchingActiveWriter = !viewerId.isEmpty() && viewerId.equals(streamActiveWriter)
                            && spkiMatches && (!remoteOrigin || peerAuthVerified);
                    if (takeover) {
                        boolean authorizedTakeover = localHostOrigin
                                || matchingActiveLease
                                || matchingActiveWriter;
                        if (!authorizedTakeover) {
                            return errWithCode(cmd, "ERR_TAKEOVER_UNAUTHORIZED",
                                    "Caller is not authorized to trigger stream takeover");
                        }
                        streamGenerationEpoch++;
                        streamActiveWriter = null;
                        streamActiveWriterSpki = "";
                        streamActiveLeaseId = null;
                        streamActiveLeaseExpiresAtMs = 0L;
                        streamActivePeerCertAuth = false;
                    }
                    if (!viewerId.isEmpty()) {
                        streamViewers.remove(viewerId);
                        if (viewerId.equals(streamActiveWriter) && spkiMatches) {
                            streamActiveWriter = null;
                            streamActiveWriterSpki = "";
                            streamActiveLeaseId = null;
                            streamActiveLeaseExpiresAtMs = 0L;
                            streamActivePeerCertAuth = false;
                        }
                    } else if (localHostOrigin || hasValidAuth) {
                        streamViewers.clear();
                        streamActiveWriter = null;
                        streamActiveWriterSpki = "";
                        streamActiveLeaseId = null;
                        streamActiveLeaseExpiresAtMs = 0L;
                        streamActivePeerCertAuth = false;
                    } else {
                        return errWithCode(cmd, "INVALID_VIEWER_ID",
                                "stream.stop without viewer_device_id requires local_host_origin or valid stream auth");
                    }
                    if (streamViewers.isEmpty()) {
                        streamTargetFps = 0;
                    }
                    return new JSONObject()
                            .put("ok", true)
                            .put("cmd", cmd)
                            .put("state", streamViewers.isEmpty() ? "IDLE_LINK_REST" : "STREAMING_ZERO_BFRAME")
                            .put("target_fps", streamTargetFps)
                            .put("viewers_count", streamViewers.size())
                            .put("active_writer_device_id", streamActiveWriter == null ? JSONObject.NULL : streamActiveWriter)
                            .put("generation_epoch", streamGenerationEpoch);
                }
            }

            case "stream.status": {
                int displayId = resolveTargetDisplayId(req);
                boolean flagSecure = isDisplayFlagSecure(displayId);
                synchronized (streamLock) {
                    String st = streamViewers.isEmpty()
                            ? "IDLE_LINK_REST"
                            : (flagSecure ? "SECURE_SURFACE_PROTECTED" : "STREAMING_ZERO_BFRAME");
                    int fps = "STREAMING_ZERO_BFRAME".equals(st) ? streamTargetFps : 0;
                    return new JSONObject()
                            .put("ok", true)
                            .put("cmd", cmd)
                            .put("state", st)
                            .put("target_fps", fps)
                            .put("viewers_count", streamViewers.size())
                            .put("active_writer_device_id", streamActiveWriter == null ? JSONObject.NULL : streamActiveWriter)
                            .put("generation_epoch", streamGenerationEpoch);
                }
            }

            case "stream.frame": {
                int displayId = resolveTargetDisplayId(req);
                boolean flagSecure = isDisplayFlagSecure(displayId);
                boolean viewerVisible = req.optBoolean("viewer_visible", true);
                synchronized (streamLock) {
                    if (streamViewers.isEmpty() || !viewerVisible) {
                        return new JSONObject()
                                .put("ok", true)
                                .put("cmd", cmd)
                                .put("state", "IDLE_LINK_REST")
                                .put("target_fps", 0)
                                .put("generation_epoch", streamGenerationEpoch);
                    }
                    if (flagSecure) {
                        return new JSONObject()
                                .put("ok", true)
                                .put("cmd", cmd)
                                .put("state", "SECURE_SURFACE_PROTECTED")
                                .put("target_fps", 0)
                                .put("allow_blind_vault_inject", true)
                                .put("generation_epoch", streamGenerationEpoch);
                    }
                }
                int maxWidth = Math.max(160, Math.min(1920, req.optInt("max_width", 720)));
                int maxShort = Math.max(160, Math.min(1920, req.optInt("max_short", maxWidth)));
                int maxLong = Math.max(maxShort, Math.min(1920, req.optInt("max_long", Math.max(maxWidth, maxWidth * 16 / 9))));
                JSONObject shotReq = new JSONObject()
                        .put("cmd", "screenshot")
                        .put("screen", req.optString("screen", "background"))
                        .put("display_id", displayId)
                        .put("max_short", maxShort)
                        .put("max_long", maxLong)
                        .put("quality", Math.max(20, Math.min(95, req.optInt("quality", 65))));
                propagateOwnerPolicy(shotReq, req);
                JSONObject shot = dispatchCommand("screenshot", shotReq);
                boolean shotOk = shot.optBoolean("ok", false);
                shot.put("cmd", cmd);
                shot.put("state", shotOk ? "STREAMING_ZERO_BFRAME" : "CAPTURE_ERROR");
                shot.put("sent_at_ms", System.currentTimeMillis());
                synchronized (streamLock) {
                    shot.put("target_fps", shotOk ? streamTargetFps : 0);
                    shot.put("generation_epoch", streamGenerationEpoch);
                }
                return shot;
            }

            case "stream.input": {
                long nowMs = System.currentTimeMillis();
                boolean peerAuthVerified = req.optBoolean("peer_stream_auth_verified", false);
                JSONObject leaseObj = req.optJSONObject("campaign_lease");
                String reqLeaseId = "";
                if (!peerAuthVerified) {
                    if (!hasValidStreamCampaignLease(leaseObj, nowMs)) {
                        return errWithCode(cmd, "UNLEASED_MUTATION_FORBIDDEN",
                                "stream.input requires valid unexpired CampaignApprovalLease or PeerStreamCapabilityCert");
                    }
                    reqLeaseId = optNonNullString(leaseObj, "campaign_id").trim();
                }
                String senderId = req.optString("sender_device_id", req.optString("src_device_id", "")).trim();
                int displayId = resolveTargetDisplayId(req);
                boolean flagSecure = isDisplayFlagSecure(displayId);
                long evEpoch = req.optLong("generation_epoch", -1L);
                String reqWriterSpki = optNonNullString(req, "peer_stream_viewer_spki_sha256").trim().toLowerCase(Locale.ROOT);
                synchronized (streamLock) {
                    if (senderId.isEmpty() || streamActiveWriter == null || !streamActiveWriter.equals(senderId)) {
                        return errWithCode(cmd, "ERR_NOT_ACTIVE_CONTROL_WRITER",
                                "Sender does not hold active control writer lock");
                    }
                    if (!streamActiveWriterSpki.isEmpty()
                            && !MessageDigest.isEqual(
                                    streamActiveWriterSpki.getBytes(StandardCharsets.UTF_8),
                                    reqWriterSpki.getBytes(StandardCharsets.UTF_8))) {
                        return errWithCode(cmd, "ERR_NOT_ACTIVE_CONTROL_WRITER",
                                "Sender SPKI does not match active control writer binding");
                    }
                    if (!peerAuthVerified) {
                        if (streamActiveLeaseId == null || !streamActiveLeaseId.equals(reqLeaseId)
                                || nowMs > streamActiveLeaseExpiresAtMs) {
                            return errWithCode(cmd, "UNLEASED_MUTATION_FORBIDDEN",
                                    streamActivePeerCertAuth
                                            ? "Caller must present peer_stream_cert + stream_pop or matching CampaignApprovalLease"
                                            : "Active stream CampaignApprovalLease missing, mismatched, or expired");
                        }
                    }
                    if (evEpoch != streamGenerationEpoch) {
                        return errWithCode(cmd, "USER_TAKEOVER_EPOCH_REVOKED",
                                "Input generation_epoch revoked by local takeover");
                    }
                }
                if (flagSecure) {
                    return errWithCode(cmd, "ERR_SECURE_SURFACE_INPUT_BLOCKED",
                            "Use blind vault injection on FLAG_SECURE windows");
                }
                String screen = req.optString("screen", "background");
                String action = req.optString("action", "tap").trim().toLowerCase(Locale.ROOT);
                boolean mutatesDisplay = !("move".equals(action) || "middle_click".equals(action));
                JSONObject subRes;
                try {
                if ("text".equals(action) || "type".equals(action)) {
                    invalidateFlagSecureCache(displayId);
                    String text = req.optString("text", "");
                    JSONObject typeReq = new JSONObject()
                            .put("cmd", "type")
                            .put("screen", screen)
                            .put("display_id", displayId)
                            .put("text", text)
                            .put("replace_existing", req.optBoolean("replace_existing", false))
                            .put("press_enter", req.optBoolean("press_enter", false));
                    propagateOwnerPolicy(typeReq, req);
                    subRes = dispatchCommand("type", typeReq);
                } else if ("key".equals(action) || "hotkey".equals(action) || "back".equals(action)
                        || "home".equals(action) || "recents".equals(action)
                        || "enter".equals(action) || "delete".equals(action)) {
                    invalidateFlagSecureCache(displayId);
                    String keyCode;
                    switch (action) {
                        case "back":
                            keyCode = "4";
                            break;
                        case "home":
                            keyCode = "3";
                            break;
                        case "recents":
                            keyCode = "187";
                            break;
                        case "enter":
                            keyCode = "66";
                            break;
                        case "delete":
                            keyCode = "67";
                            break;
                        default:
                            keyCode = optNonNullString(req, "keycode");
                            if (keyCode.isEmpty()) {
                                keyCode = optNonNullString(req, "key");
                            }
                            break;
                    }
                    if (keyCode.isEmpty()) {
                        return errWithCode(cmd, "MISSING_FIELD", "stream.input action='key' requires 'keycode'");
                    }
                    JSONObject keyReq = new JSONObject()
                            .put("cmd", "key")
                            .put("screen", screen)
                            .put("display_id", displayId)
                            .put("keycode", keyCode);
                    JSONArray mergedMods = collectStreamKeyModifiers(req);
                    if (mergedMods.length() > 0) {
                        keyReq.put("modifiers", mergedMods);
                    }
                    propagateOwnerPolicy(keyReq, req);
                    subRes = dispatchCommand("key", keyReq);
                } else {
                    double nx = req.optDouble("norm_x", Double.NaN);
                    double ny = req.optDouble("norm_y", Double.NaN);
                    if (Double.isNaN(nx) || Double.isNaN(ny) || nx < 0.0 || nx > 1.0 || ny < 0.0 || ny > 1.0) {
                        return errWithCode(cmd, "ERR_OUT_OF_BOUNDS_COORDS",
                                "Normalized coordinates must be finite floats in [0.0, 1.0]");
                    }
                    int[] metrics = queryDisplayMetrics(displayId);
                    int dispW = Math.max(1, metrics[0]);
                    int dispH = Math.max(1, metrics[1]);
                    int px = (int) Math.round(nx * Math.max(1, dispW - 1));
                    int py = (int) Math.round(ny * Math.max(1, dispH - 1));
                    if ("tap".equals(action) || "click".equals(action)) {
                        invalidateFlagSecureCache(displayId);
                        JSONObject tapReq = new JSONObject()
                                .put("cmd", "tap")
                                .put("screen", screen)
                                .put("display_id", displayId)
                                .put("x", px)
                                .put("y", py);
                        propagateOwnerPolicy(tapReq, req);
                        subRes = dispatchCommand("tap", tapReq);
                    } else if ("double_click".equals(action) || "double_tap".equals(action)) {
                        invalidateFlagSecureCache(displayId);
                        JSONObject tapReq = new JSONObject()
                                .put("cmd", "tap")
                                .put("screen", screen)
                                .put("display_id", displayId)
                                .put("x", px)
                                .put("y", py);
                        propagateOwnerPolicy(tapReq, req);
                        subRes = dispatchCommand("tap", tapReq);
                        if (subRes.optBoolean("ok", false)) {
                            try {
                                Thread.sleep(60L);
                            } catch (InterruptedException ie) {
                                Thread.currentThread().interrupt();
                            }
                            subRes = dispatchCommand("tap", tapReq);
                        }
                    } else if ("move".equals(action)) {
                        // Touch-only Android hosts acknowledge cursor glide cleanly without failing.
                        subRes = new JSONObject()
                                .put("ok", true)
                                .put("display_id", displayId)
                                .put("moved", true);
                    } else if ("long_press".equals(action) || "right_click".equals(action)) {
                        invalidateFlagSecureCache(displayId);
                        long lpMs = Math.max(100L, Math.min(5_000L, req.optLong("long_press_ms", 650L)));
                        JSONObject tapReq = new JSONObject()
                                .put("cmd", "tap")
                                .put("screen", screen)
                                .put("display_id", displayId)
                                .put("x", px)
                                .put("y", py)
                                .put("long_press_ms", lpMs);
                        propagateOwnerPolicy(tapReq, req);
                        subRes = dispatchCommand("tap", tapReq);
                    } else if ("middle_click".equals(action)) {
                        subRes = new JSONObject()
                                .put("ok", true)
                                .put("display_id", displayId)
                                .put("ignored", true);
                    } else if ("drag".equals(action) || "swipe".equals(action)) {
                        invalidateFlagSecureCache(displayId);
                        double nx2 = req.optDouble("end_norm_x", req.optDouble("norm_x2", req.optDouble("to_norm_x", Double.NaN)));
                        double ny2 = req.optDouble("end_norm_y", req.optDouble("norm_y2", req.optDouble("to_norm_y", Double.NaN)));
                        if (Double.isNaN(nx2) || Double.isNaN(ny2) || nx2 < 0.0 || nx2 > 1.0 || ny2 < 0.0 || ny2 > 1.0) {
                            return errWithCode(cmd, "ERR_OUT_OF_BOUNDS_COORDS",
                                    "drag/swipe requires finite norm_x2/norm_y2 in [0.0, 1.0]");
                        }
                        int px2 = (int) Math.round(nx2 * Math.max(1, dispW - 1));
                        int py2 = (int) Math.round(ny2 * Math.max(1, dispH - 1));
                        int durMs = Math.max(50, Math.min(3_000, req.optInt("duration_ms", 260)));
                        JSONObject swipeReq = new JSONObject()
                                .put("cmd", "swipe")
                                .put("screen", screen)
                                .put("display_id", displayId)
                                .put("x1", px)
                                .put("y1", py)
                                .put("x2", px2)
                                .put("y2", py2)
                                .put("duration_ms", durMs);
                        propagateOwnerPolicy(swipeReq, req);
                        subRes = dispatchCommand("swipe", swipeReq);
                    } else if ("scroll".equals(action)) {
                        invalidateFlagSecureCache(displayId);
                        double dx = req.optDouble("delta_x", 0.0);
                        double dy = req.optDouble("delta_y", 0.0);
                        if (!Double.isFinite(dx) || !Double.isFinite(dy)) {
                            return errWithCode(cmd, "ERR_OUT_OF_BOUNDS_COORDS",
                                    "scroll delta_x/delta_y must be finite");
                        }
                        int sx2 = Math.max(0, Math.min(dispW - 1, (int) Math.round(px - dx)));
                        int sy2 = Math.max(0, Math.min(dispH - 1, (int) Math.round(py - dy)));
                        if (sx2 == px && sy2 == py) {
                            int step = Math.max(120, dispH / 5);
                            sy2 = dy >= 0 ? Math.max(0, py - step) : Math.min(dispH - 1, py + step);
                        }
                        int durMs = Math.max(120, Math.min(1_500, req.optInt("duration_ms", 240)));
                        JSONObject swipeReq = new JSONObject()
                                .put("cmd", "swipe")
                                .put("screen", screen)
                                .put("display_id", displayId)
                                .put("x1", px)
                                .put("y1", py)
                                .put("x2", sx2)
                                .put("y2", sy2)
                                .put("duration_ms", durMs);
                        propagateOwnerPolicy(swipeReq, req);
                        subRes = dispatchCommand("swipe", swipeReq);
                    } else {
                        return errWithCode(cmd, "ERR_UNSUPPORTED_INPUT_ACTION",
                                "Unsupported stream.input action: " + action);
                    }
                    subRes.put("px", px);
                    subRes.put("py", py);
                }
                } finally {
                    if (mutatesDisplay) {
                        invalidateFlagSecureCache(displayId);
                    }
                }
                subRes.put("cmd", cmd);
                subRes.put("action", action);
                subRes.put("accepted", subRes.optBoolean("ok", false));
                subRes.put("backend", "uid2000_input_manager");
                subRes.put("generation_epoch", evEpoch);
                return subRes;
            }

            case "internal.local_shell": {
                if (!req.optBoolean("local_host_origin", false) || req.optBoolean("remote_origin", false)) {
                    return errWithCode(cmd, "INTERNAL_LOCAL_ONLY",
                            "internal.local_shell is strictly restricted to local on-device terminal");
                }
                String shellCmd = req.optString("command", "").trim();
                if (shellCmd.isEmpty()) {
                    return errWithCode(cmd, "EMPTY_COMMAND", "Local shell command must not be empty");
                }
                ProcResult pr = execProcessResult(Arrays.asList("/system/bin/sh", "-c", shellCmd), 15_000L);
                return new JSONObject()
                        .put("ok", !pr.timedOut && pr.exitCode == 0)
                        .put("cmd", cmd)
                        .put("uid", 2000)
                        .put("exit_code", pr.exitCode)
                        .put("timed_out", pr.timedOut)
                        .put("output", pr.output == null ? "" : pr.output);
            }

            default:
                return err("Unsupported command: " + cmd);
        }
    }

    /**
     * Parses `dumpsys window windows` output per `Window #` block to detect visible FLAG_SECURE windows
     * on exact `displayId=<id>(?![0-9])`. Fails closed (`true`) on null/empty input.
     */
    static boolean parseDumpsysDisplayFlagSecure(String dumpsysOutput, int displayId) {
        return OwnerPolicy.parseDumpsysDisplayFlagSecure(dumpsysOutput, displayId);
    }

    private static JSONArray collectStreamKeyModifiers(JSONObject req) {
        Set<String> mods = new LinkedHashSet<>();
        Object rawMods = req.opt("modifiers");
        if (rawMods instanceof JSONArray) {
            JSONArray arr = (JSONArray) rawMods;
            for (int i = 0; i < arr.length(); i++) {
                String s = arr.optString(i, "").trim().toLowerCase(Locale.ROOT);
                if (!s.isEmpty()) mods.add(s);
            }
        } else if (rawMods instanceof String) {
            for (String part : ((String) rawMods).split("[,+\\s]+")) {
                String s = part.trim().toLowerCase(Locale.ROOT);
                if (!s.isEmpty()) mods.add(s);
            }
        }
        if (req.optBoolean("ctrl", false)) mods.add("ctrl");
        if (req.optBoolean("alt", false)) mods.add("alt");
        if (req.optBoolean("shift", false)) mods.add("shift");
        if (req.optBoolean("super", false) || req.optBoolean("meta", false) || req.optBoolean("cmd", false)) {
            mods.add("meta");
        }
        JSONArray out = new JSONArray();
        for (String m : mods) {
            out.put(m);
        }
        return out;
    }

    private void invalidateFlagSecureCache(int displayId) {
        flagSecureGeneration.incrementAndGet();
        flagSecureCache.remove(displayId);
    }

    /**
     * Reads actual FLAG_SECURE state from WindowManager for the target display (never trusts caller input),
     * with a 500 ms monotonic TTL cache invalidated on input/window transitions (#402).
     * Stamps pre-exec monotonic time and generation token to prevent invalidation races; strictly fails closed (`true`).
     */
    private boolean isDisplayFlagSecure(int displayId) {
        long nowMs = SystemClock.elapsedRealtime();
        FlagSecureCacheEntry cached = flagSecureCache.get(displayId);
        if (cached != null && nowMs >= cached.checkedElapsedMs && (nowMs - cached.checkedElapsedMs) < FLAG_SECURE_CACHE_TTL_MS) {
            return cached.secure;
        }
        long startGen = flagSecureGeneration.get();
        long startElapsed = SystemClock.elapsedRealtime();
        try {
            ProcResult pr = execProcessResult(Arrays.asList("/system/bin/dumpsys", "window", "windows"), 3_000L);
            if (pr == null || pr.timedOut || pr.exitCode != 0 || pr.output == null || pr.output.trim().isEmpty()) {
                flagSecureCache.remove(displayId);
                return true;
            }
            boolean secure = parseDumpsysDisplayFlagSecure(pr.output, displayId);
            if (flagSecureGeneration.get() == startGen) {
                flagSecureCache.put(displayId, new FlagSecureCacheEntry(secure, startElapsed));
            }
            return secure;
        } catch (Throwable ignored) {
            flagSecureCache.remove(displayId);
            return true;
        }
    }

    /**
     * Captures Display 0 via uid-2000 `/system/bin/screencap -p` (argv-array, zero MediaProjection popups per ADR-003),
     * downscales with bounded pre-decode `inJustDecodeBounds`, and encodes compact JPEG (#402).
     */
    private JSONObject captureMainDisplayJpegJson(int maxShort, int maxLong, int quality) throws Exception {
        byte[] pngBytes = execProcessBytes(Arrays.asList("/system/bin/screencap", "-p"), 3_000L, 16 * 1024 * 1024);
        if (pngBytes == null || pngBytes.length == 0) {
            return errWithCode("screenshot", "CAPTURE_ERROR", "Display 0 screencap returned empty output.");
        }
        android.graphics.BitmapFactory.Options bounds = new android.graphics.BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        android.graphics.BitmapFactory.decodeByteArray(pngBytes, 0, pngBytes.length, bounds);
        int origW = bounds.outWidth;
        int origH = bounds.outHeight;
        if (origW <= 0 || origH <= 0) {
            return errWithCode("screenshot", "CAPTURE_ERROR", "Failed reading Display 0 screencap dimensions.");
        }
        int sample = 1;
        while (((origW / sample) > 2560 || (origH / sample) > 2560) && sample < (1 << 20)) {
            sample *= 2;
        }
        android.graphics.BitmapFactory.Options decodeOpts = new android.graphics.BitmapFactory.Options();
        decodeOpts.inSampleSize = sample;
        Bitmap raw = android.graphics.BitmapFactory.decodeByteArray(pngBytes, 0, pngBytes.length, decodeOpts);
        if (raw == null) {
            return errWithCode("screenshot", "CAPTURE_ERROR", "Failed decoding Display 0 screencap image.");
        }
        Bitmap scaled = raw;
        try {
            int rw = raw.getWidth();
            int rh = raw.getHeight();
            int shortSide = Math.min(rw, rh);
            int longSide = Math.max(rw, rh);
            double scale = 1.0;
            if (maxShort > 0 && shortSide > maxShort) {
                scale = Math.min(scale, (double) maxShort / (double) shortSide);
            }
            if (maxLong > 0 && longSide > maxLong) {
                scale = Math.min(scale, (double) maxLong / (double) longSide);
            }
            if (scale < 0.999) {
                int tw = Math.max(1, (int) Math.round(rw * scale));
                int th = Math.max(1, (int) Math.round(rh * scale));
                scaled = Bitmap.createScaledBitmap(raw, tw, th, true);
            }
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            int q = Math.max(20, Math.min(95, quality));
            scaled.compress(Bitmap.CompressFormat.JPEG, q, baos);
            byte[] jpeg = baos.toByteArray();
            return new JSONObject()
                    .put("ok", true)
                    .put("width", scaled.getWidth())
                    .put("height", scaled.getHeight())
                    .put("orig_width", origW)
                    .put("orig_height", origH)
                    .put("format", "jpeg")
                    .put("jpeg_base64", Base64.encodeToString(jpeg, Base64.NO_WRAP));
        } finally {
            if (scaled != raw && !scaled.isRecycled()) {
                scaled.recycle();
            }
            if (!raw.isRecycled()) {
                raw.recycle();
            }
        }
    }

    private static byte[] execProcessBytes(List<String> argv, long timeoutMs, int maxBytes) {
        Process proc = null;
        try {
            proc = new ProcessBuilder(argv).redirectErrorStream(false).start();
            final Process pRef = proc;
            final ByteArrayOutputStream out = new ByteArrayOutputStream();
            final java.util.concurrent.atomic.AtomicBoolean truncated = new java.util.concurrent.atomic.AtomicBoolean(false);
            Thread stderrDrain = new Thread(() -> {
                try (InputStream es = pRef.getErrorStream()) {
                    byte[] sink = new byte[4096];
                    while (es.read(sink) >= 0) {
                        // Drain stderr so child never deadlocks on a full pipe buffer.
                    }
                } catch (Throwable ignored) {
                }
            }, "chaos-screencap-err");
            stderrDrain.setDaemon(true);
            stderrDrain.start();
            Thread reader = new Thread(() -> {
                try (InputStream is = pRef.getInputStream()) {
                    byte[] buf = new byte[16384];
                    int n;
                    int total = 0;
                    while ((n = is.read(buf)) >= 0) {
                        if (total + n > maxBytes) {
                            truncated.set(true);
                            pRef.destroyForcibly();
                            break;
                        }
                        out.write(buf, 0, n);
                        total += n;
                    }
                } catch (Throwable ignored) {
                }
            }, "chaos-screencap-read");
            reader.setDaemon(true);
            reader.start();
            boolean finished = proc.waitFor(Math.max(200L, timeoutMs), java.util.concurrent.TimeUnit.MILLISECONDS);
            if (!finished) {
                proc.destroyForcibly();
                reader.join(250L);
                stderrDrain.join(150L);
                return null;
            }
            reader.join(500L);
            stderrDrain.join(250L);
            if (truncated.get() || proc.exitValue() != 0) {
                return null;
            }
            return out.toByteArray();
        } catch (Throwable ignored) {
            if (proc != null) {
                try {
                    proc.destroyForcibly();
                } catch (Throwable ignored2) {
                }
            }
            return null;
        }
    }

    private int resolveTargetDisplayId(JSONObject req) throws Exception {
        String screen = req.optString("screen", "background").trim().toLowerCase(Locale.ROOT);
        String surface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
        if ("main".equals(screen) || "foreground".equals(surface) || req.optInt("display_id", -1) == 0) {
            return 0;
        }
        int explicit = req.optInt("display_id", -1);
        synchronized (screens) {
            if (explicit > 0 && screens.containsKey(explicit)) {
                return explicit;
            }
        }
        return getOrCreatePrimaryBgScreen(req).displayId;
    }

    private VirtualScreen getOrCreatePrimaryBgScreen(JSONObject req) throws Exception {
        synchronized (screens) {
            if (primaryBgDisplayId != null && screens.containsKey(primaryBgDisplayId)) {
                return screens.get(primaryBgDisplayId);
            }
            if (!screens.isEmpty()) {
                VirtualScreen first = screens.values().iterator().next();
                primaryBgDisplayId = first.displayId;
                return first;
            }
        }
        int[] m0 = queryDisplayMetrics(0);
        int w = req.optInt("width", m0[0]);
        int h = req.optInt("height", m0[1]);
        int dpi = req.optInt("dpi", m0[2]);
        VirtualScreen created = VirtualScreen.create(shellCtx, w, h, dpi);
        synchronized (screens) {
            screens.put(created.displayId, created);
            primaryBgDisplayId = created.displayId;
        }
        return created;
    }

    private int releaseAllDisplays() {
        int count;
        synchronized (screens) {
            count = screens.size();
            for (VirtualScreen s : screens.values()) {
                try {
                    s.close();
                } catch (Throwable ignored) {
                }
            }
            screens.clear();
            primaryBgDisplayId = null;
        }
        return count;
    }

    private void pulseIfManaged(int displayId) {
        VirtualScreen s;
        synchronized (screens) {
            s = screens.get(displayId);
        }
        if (s != null) {
            s.pulseUserActivity();
        }
    }

    private int releaseDisplaysForIdle() {
        int expiredId = -1;
        int count;
        synchronized (screens) {
            if (primaryBgDisplayId != null && primaryBgDisplayId > 0) {
                expiredId = primaryBgDisplayId;
            } else if (!screens.isEmpty()) {
                expiredId = screens.keySet().iterator().next();
            }
            count = screens.size();
            for (VirtualScreen s : screens.values()) {
                try {
                    s.close();
                } catch (Throwable ignored) {
                }
            }
            screens.clear();
            primaryBgDisplayId = null;
        }
        if (count > 0 || expiredId > 0) {
            rolloverTracker.onIdleExpired(expiredId);
        }
        return count;
    }

    private int relaunchLastTargetOnNewBgDisplay(JSONObject req, String target, OwnerPolicy ownerPolicy) {
        if (target == null || target.trim().isEmpty() || !SAFE_PKG_OR_COMP.matcher(target.trim()).matches()) {
            return -1;
        }
        String cleanTarget = target.trim();
        String pkgOnly = cleanTarget.contains("/")
                ? cleanTarget.substring(0, cleanTarget.indexOf('/'))
                : cleanTarget;
        if (!ownerPolicy.evaluateStep("launch", pkgOnly, null, false).allowed) {
            return -1;
        }
        String fg0 = queryForegroundPackageOnDisplay(0);
        if (fg0 == null || pkgOnly.equals(fg0)) {
            return -1;
        }
        long genBefore = cancelGen.get();
        synchronized (screens) {
            if (!screens.isEmpty()) {
                return -1;
            }
        }
        VirtualScreen created = null;
        boolean registered = false;
        try {
            int[] m0 = queryDisplayMetrics(0);
            int w = req.optInt("width", m0[0]);
            int h = req.optInt("height", m0[1]);
            int dpi = req.optInt("dpi", m0[2]);
            created = VirtualScreen.create(shellCtx, w, h, dpi);
            synchronized (screens) {
                if (cancelGen.get() != genBefore || !screens.isEmpty()) {
                    registered = false;
                } else {
                    screens.put(created.displayId, created);
                    primaryBgDisplayId = created.displayId;
                    registered = true;
                }
            }
            if (!registered) {
                try {
                    created.close();
                } catch (Throwable ignored) {
                }
                return -1;
            }
            int group = queryDisplayGroup(created.displayId);
            int mainState = queryDisplayState(0);
            if (checkDisplayGroup0Awake(group, mainState) != null) {
                removeAndCloseSingleScreen(created);
                return -1;
            }
            String component = cleanTarget.contains("/") ? cleanTarget : resolveLauncherComponent(pkgOnly);
            pulseIfManaged(created.displayId);
            ProcResult pr = execProcessResult(Arrays.asList(
                    "/system/bin/am", "start", "--display", String.valueOf(created.displayId), "-n", component),
                    10_000L);
            String out = pr.output;
            boolean ok = !pr.timedOut
                    && pr.exitCode == 0
                    && !out.contains("Error:")
                    && !out.contains("Error type")
                    && !out.contains("Exception")
                    && !out.contains(TRAMPOLINE_DELIVERED_WARNING);
            if (!ok) {
                removeAndCloseSingleScreen(created);
                return -1;
            }
            boolean stillValid;
            synchronized (screens) {
                stillValid = cancelGen.get() == genBefore && screens.get(created.displayId) == created;
                if (stillValid) {
                    rolloverTracker.onBackgroundLaunched(created.displayId, cleanTarget);
                }
            }
            if (!stillValid) {
                removeAndCloseSingleScreen(created);
                return -1;
            }
            return created.displayId;
        } catch (Throwable ignored) {
            if (created != null) {
                if (registered) {
                    removeAndCloseSingleScreen(created);
                } else {
                    try {
                        created.close();
                    } catch (Throwable closeIgnored) {
                    }
                }
            }
            return -1;
        }
    }

    private void removeAndCloseSingleScreen(VirtualScreen screen) {
        synchronized (screens) {
            if (screens.get(screen.displayId) == screen) {
                screens.remove(screen.displayId);
            }
            if (primaryBgDisplayId != null && primaryBgDisplayId.intValue() == screen.displayId) {
                primaryBgDisplayId = null;
            }
        }
        try {
            screen.close();
        } catch (Throwable ignored) {
        }
    }

    private void startIdleDisplayReaper() {
        Thread t = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(30_000L);
                } catch (InterruptedException e) {
                    return;
                }
                if (System.currentTimeMillis() - lastCommandAt > IDLE_RELEASE_MS) {
                    releaseDisplaysForIdle();
                }
            }
        }, "chaoscontrol-idle-reaper");
        t.setDaemon(true);
        t.start();
    }

    // -------------------------------------------------------------------------
    // Process & Resolver Helpers (Strict argv arrays, zero shell interpolation)
    // -------------------------------------------------------------------------

    private static String resolveLauncherComponent(String pkg) throws Exception {
        String out = execProcess(Arrays.asList(
                "/system/bin/cmd", "package", "resolve-activity", "--brief",
                "-c", "android.intent.category.LAUNCHER", pkg), 8_000L);
        String candidate = "";
        for (String line : out.split("\\r?\\n")) {
            String trimmed = line.trim();
            if (trimmed.contains("/") && SAFE_PKG_OR_COMP.matcher(trimmed).matches()) {
                candidate = trimmed;
            }
        }
        if (candidate.isEmpty()) {
            throw new IllegalStateException("No LAUNCHER activity found for package '" + pkg + "'.");
        }
        return candidate;
    }

    private void execTap(int displayId, int x, int y) throws Exception {
        pulseIfManaged(displayId);
        execProcess(Arrays.asList(
                "/system/bin/input", "-d", String.valueOf(displayId),
                "tap", String.valueOf(x), String.valueOf(y)), 6_000L);
    }

    private void execSwipe(int displayId, int x1, int y1, int x2, int y2, int durationMs) throws Exception {
        pulseIfManaged(displayId);
        execProcess(Arrays.asList(
                "/system/bin/input", "-d", String.valueOf(displayId),
                "swipe", String.valueOf(x1), String.valueOf(y1),
                String.valueOf(x2), String.valueOf(y2), String.valueOf(durationMs)), 8_000L);
    }

    private boolean sleepUntilCancelled(long startCancelGen, long ms) {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, ms));
        while (true) {
            if (cancelGen.get() != startCancelGen) {
                return true;
            }
            long remainingNs = deadlineNs - System.nanoTime();
            if (remainingNs <= 0L) {
                return false;
            }
            long sleepMs = Math.min(100L, Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remainingNs)));
            try {
                Thread.sleep(sleepMs);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return true;
            }
        }
    }

    private static JSONObject scrollCancelledResult(String cmd, int displayId, int scrollsPerformed) throws Exception {
        return new JSONObject()
                .put("ok", false)
                .put("cmd", cmd)
                .put("display_id", displayId)
                .put("found", false)
                .put("scrolls_performed", scrollsPerformed)
                .put("error_code", "USER_STOPPED_GUIDE")
                .put("error", "User stopped Guide HUD; scroll loop aborted.");
    }

    private List<Map<String, Object>> querySafeNodes(int displayId, int maxNodes, Set<String> excludedPkgs) throws Exception {
        pulseIfManaged(displayId);
        JSONObject rawTree = buildCompactTree(displayId, maxNodes);
        JSONObject safeTree = new JSONObject(ShaftMcpMobileAdapter.redactSensitiveNodes(rawTree.toString()));
        List<Map<String, Object>> nodes = jsonArrayToNodeMaps(safeTree.optJSONArray("nodes"));
        return excludedPkgs.isEmpty() ? nodes : maskExcludedOrUnknownPackages(nodes, excludedPkgs);
    }

    private static List<Map<String, Object>> maskExcludedOrUnknownPackages(
            List<Map<String, Object>> nodes,
            Set<String> excludedPkgs) {
        if (excludedPkgs.isEmpty()) {
            return nodes;
        }
        List<Map<String, Object>> masked = ShaftMcpMobileAdapter.maskExcludedPackages(nodes, excludedPkgs);
        for (int i = 0; i < masked.size(); i++) {
            Map<String, Object> m = masked.get(i);
            if (m == null || Boolean.TRUE.equals(m.get("masked"))) continue;
            if (ShaftMcpMobileAdapter.normalizePackageToken(nodeStr(m, "package")).isEmpty()) {
                Map<String, Object> redacted = new LinkedHashMap<>();
                redacted.put("ref", m.getOrDefault("ref", ""));
                redacted.put("package", "[UNKNOWN_PACKAGE]");
                redacted.put("masked", Boolean.TRUE);
                redacted.put("text", "[MASKED_PACKAGE]");
                masked.set(i, redacted);
            }
        }
        return masked;
    }

    private static JSONArray nodeMapsToJsonArray(List<Map<String, Object>> nodes) throws Exception {
        return new JSONArray(ShaftMcpMobileAdapter.MiniJson.stringify(nodes, false));
    }

    private static JSONObject nodeMapToJson(Map<String, Object> node) throws Exception {
        return new JSONObject(ShaftMcpMobileAdapter.MiniJson.stringify(node, false));
    }

    static String optStrictString(JSONObject req, String key) {
        if (req == null || !req.has(key) || req.isNull(key)) {
            return "";
        }
        Object raw = req.opt(key);
        if (!(raw instanceof String)) {
            throw new IllegalArgumentException("INVALID_SELECTOR: '" + key + "' must be a string");
        }
        return (String) raw;
    }

    static Set<String> extractExcludedPackages(JSONObject req) {
        Set<String> out = new LinkedHashSet<>();
        if (req == null || !req.has("exclude_packages") || req.isNull("exclude_packages")) {
            return out;
        }
        Object raw = req.opt("exclude_packages");
        if (!(raw instanceof JSONArray)) {
            throw new IllegalArgumentException(
                    "EXCLUDE_PACKAGES_INVALID: exclude_packages must be a JSON array of non-empty package strings");
        }
        JSONArray arr = (JSONArray) raw;
        for (int i = 0; i < arr.length(); i++) {
            if (arr.isNull(i)) {
                throw new IllegalArgumentException(
                        "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] must be a non-empty string");
            }
            Object v = arr.opt(i);
            if (!(v instanceof String)) {
                throw new IllegalArgumentException(
                        "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] must be a non-empty string");
            }
            String pkg = ((String) v).trim();
            if (pkg.isEmpty()) {
                throw new IllegalArgumentException(
                        "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] must not be blank");
            }
            out.add(pkg);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> jsonArrayToNodeMaps(JSONArray arr) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (arr == null) return out;
        Object parsed = ShaftMcpMobileAdapter.MiniJson.parse(arr.toString());
        if (parsed instanceof List) {
            for (Object item : (List<?>) parsed) {
                if (item instanceof Map) {
                    out.add((Map<String, Object>) item);
                }
            }
        }
        return out;
    }

    static boolean hasSelector(String text, String target, String contentDesc, String resourceId, String nodeRef) {
        return !safeTrim(text).isEmpty()
                || !safeTrim(target).isEmpty()
                || !safeTrim(contentDesc).isEmpty()
                || !safeTrim(resourceId).isEmpty()
                || !safeTrim(nodeRef).isEmpty();
    }

    static Map<String, Object> findMatchingNode(
            List<Map<String, Object>> nodes,
            String text,
            String target,
            String contentDesc,
            String resourceId,
            String nodeRef) {
        return findMatchingNode(nodes, text, target, contentDesc, resourceId, nodeRef, false);
    }

    static Map<String, Object> findMatchingNode(
            List<Map<String, Object>> nodes,
            String text,
            String target,
            String contentDesc,
            String resourceId,
            String nodeRef,
            boolean forTap) {
        return findMatchingNode(nodes, text, target, contentDesc, resourceId, nodeRef, forTap, false);
    }

    static Map<String, Object> findMatchingNode(
            List<Map<String, Object>> nodes,
            String text,
            String target,
            String contentDesc,
            String resourceId,
            String nodeRef,
            boolean forTap,
            boolean exactMatch) {
        String wantTextLow = safeTrim(text).toLowerCase(Locale.ROOT);
        String wantTarget = safeTrim(target);
        String wantTargetLow = wantTarget.toLowerCase(Locale.ROOT);
        String wantDescLow = safeTrim(contentDesc).toLowerCase(Locale.ROOT);
        String wantRes = safeTrim(resourceId);
        String wantRef = safeTrim(nodeRef);
        if (nodes == null || (wantTextLow.isEmpty() && wantTarget.isEmpty()
                && wantDescLow.isEmpty() && wantRes.isEmpty() && wantRef.isEmpty())) {
            return null;
        }
        Map<String, Object> best = null;
        int bestScore = -1;
        for (Map<String, Object> n : nodes) {
            if (n == null || Boolean.TRUE.equals(n.get("masked"))) continue;
            boolean isPw = Boolean.TRUE.equals(n.get("password"))
                    || Boolean.TRUE.equals(n.get("isPassword"))
                    || Boolean.TRUE.equals(n.get("is_password"))
                    || "password".equalsIgnoreCase(nodeStr(n, "input_type"));
            if (forTap && (isPw || Boolean.FALSE.equals(n.get("enabled")))) continue;
            String nRef = nodeStr(n, "ref");
            String nId = nodeStr(n, "id");
            String nResId = nodeStr(n, "resource_id");
            String nTextLow = isPw ? "" : nodeStr(n, "text").toLowerCase(Locale.ROOT);
            String nDesc = isPw ? "" : firstNonEmpty(
                    nodeStr(n, "desc"), nodeStr(n, "content_desc"), nodeStr(n, "contentDescription"));
            String nDescLow = nDesc.toLowerCase(Locale.ROOT);

            if (!wantRef.isEmpty() && !wantRef.equals(nRef)) continue;
            if (!wantRes.isEmpty()) {
                boolean qualified = wantRes.contains(":id/");
                boolean resMatch = qualified
                        ? nResId.equals(wantRes)
                        : (nId.equals(wantRes) || nResId.equals(wantRes) || nResId.endsWith(":id/" + wantRes));
                if (!resMatch) {
                    continue;
                }
            }
            if (!wantDescLow.isEmpty()) {
                boolean descMatched = exactMatch ? nDescLow.equals(wantDescLow) : nDescLow.contains(wantDescLow);
                if (!descMatched) continue;
            }
            if (!wantTextLow.isEmpty()) {
                boolean textMatched = exactMatch ? nTextLow.equals(wantTextLow) : nTextLow.contains(wantTextLow);
                if (!textMatched) continue;
            }
            if (!wantTarget.isEmpty()) {
                boolean tgtMatched = exactMatch
                        ? (nTextLow.equals(wantTargetLow)
                            || nDescLow.equals(wantTargetLow)
                            || nId.equalsIgnoreCase(wantTarget)
                            || nResId.equalsIgnoreCase(wantTarget)
                            || nRef.equals(wantTarget))
                        : (nTextLow.contains(wantTargetLow)
                            || nDescLow.contains(wantTargetLow)
                            || nId.toLowerCase(Locale.ROOT).contains(wantTargetLow)
                            || nResId.toLowerCase(Locale.ROOT).contains(wantTargetLow)
                            || nRef.equals(wantTarget));
                if (!tgtMatched) {
                    continue;
                }
            }
            if (!forTap && !exactMatch) {
                return n;
            }
            boolean isExact = (!wantTextLow.isEmpty() && nTextLow.equals(wantTextLow))
                    || (!wantDescLow.isEmpty() && nDescLow.equals(wantDescLow))
                    || (!wantTargetLow.isEmpty() && (nTextLow.equals(wantTargetLow) || nDescLow.equals(wantTargetLow)));
            boolean isClickable = Boolean.TRUE.equals(n.get("clickable"));
            int score = (isExact ? 2 : 0) + (isClickable ? 1 : 0);
            if (score > bestScore) {
                bestScore = score;
                best = n;
                if (bestScore == 3) {
                    return best;
                }
            }
        }
        return best;
    }

    static List<Map<String, Object>> findAllMatchingNodes(
            List<Map<String, Object>> nodes,
            String text,
            String target,
            String contentDesc,
            String resourceId,
            String nodeRef,
            boolean forTap) {
        List<Map<String, Object>> hits = new ArrayList<>();
        if (nodes == null) {
            return hits;
        }
        for (Map<String, Object> n : nodes) {
            Map<String, Object> hit = findMatchingNode(
                    Collections.singletonList(n), text, target, contentDesc, resourceId, nodeRef, forTap);
            if (hit != null) {
                hits.add(hit);
            }
        }
        return hits;
    }

    static int[] nodeBounds(Map<String, Object> node) {
        if (node == null) {
            return null;
        }
        Object raw = node.get("bounds");
        if (!(raw instanceof List) || ((List<?>) raw).size() < 4) {
            return null;
        }
        List<?> b = (List<?>) raw;
        try {
            return new int[]{
                    ((Number) b.get(0)).intValue(),
                    ((Number) b.get(1)).intValue(),
                    ((Number) b.get(2)).intValue(),
                    ((Number) b.get(3)).intValue()
            };
        } catch (RuntimeException ex) {
            return null;
        }
    }

    static String spatialRelationOf(JSONObject req) {
        if (req == null) {
            return "";
        }
        for (String rel : new String[]{"below", "above", "leftOf", "rightOf"}) {
            if (req.has(rel) && !req.isNull(rel)) {
                return rel;
            }
        }
        return "";
    }

    static Map<String, Object> refineSpatialMatch(
            JSONObject req,
            List<Map<String, Object>> nodes,
            Map<String, Object> fallback,
            boolean forTap) {
        String rel = spatialRelationOf(req);
        if (rel.isEmpty()) {
            return fallback;
        }
        String anchorSel;
        try {
            anchorSel = optStrictString(req, rel).trim();
        } catch (IllegalArgumentException iae) {
            return null;
        }
        if (anchorSel.isEmpty()) {
            return fallback;
        }
        Map<String, Object> anchor = findMatchingNode(nodes, anchorSel, anchorSel, anchorSel, anchorSel, anchorSel, false);
        int[] anchorBounds = nodeBounds(anchor);
        if (anchorBounds == null) {
            return null;
        }
        String selText, selTarget, selDesc, selResId, selRef;
        try {
            selText = optStrictString(req, "text");
            selTarget = optStrictString(req, "target");
            selDesc = optStrictString(req, "content_desc");
            selResId = optStrictString(req, "resource_id");
            selRef = optStrictString(req, "node_ref");
        } catch (IllegalArgumentException iae) {
            return fallback;
        }
        List<Map<String, Object>> candidates = hasSelector(selText, selTarget, selDesc, selResId, selRef)
                ? findAllMatchingNodes(nodes, selText, selTarget, selDesc, selResId, selRef, forTap)
                : (nodes == null ? Collections.emptyList() : nodes);
        for (Map<String, Object> cand : candidates) {
            if (cand == null || Boolean.TRUE.equals(cand.get("masked"))) continue;
            if (forTap && Boolean.FALSE.equals(cand.get("enabled"))) continue;
            if (AndroidTreeCompact.spatiallyRelated(nodeBounds(cand), anchorBounds, rel)) {
                return cand;
            }
        }
        return null;
    }

    static List<AccessibilityWindowInfo> canonicalWindowRoots(List<AccessibilityWindowInfo> windows) {
        List<AccessibilityWindowInfo> ordered = new ArrayList<>();
        if (windows != null) {
            ordered.addAll(windows);
        }
        ordered.sort(new Comparator<AccessibilityWindowInfo>() {
            @Override
            public int compare(AccessibilityWindowInfo a, AccessibilityWindowInfo b) {
                if (a == null && b == null) return 0;
                if (a == null) return 1;
                if (b == null) return -1;
                Rect ba = new Rect();
                Rect bb = new Rect();
                a.getBoundsInScreen(ba);
                b.getBoundsInScreen(bb);
                AccessibilityNodeInfo ra = a.getRoot();
                AccessibilityNodeInfo rb = b.getRoot();
                String pa = (ra != null && ra.getPackageName() != null) ? ra.getPackageName().toString() : "";
                String pb = (rb != null && rb.getPackageName() != null) ? rb.getPackageName().toString() : "";
                return AndroidTreeCompact.compareWindowRoot(
                        a.getLayer(), a.getType(), pa, ba.left, ba.top, ba.right, ba.bottom,
                        b.getLayer(), b.getType(), pb, bb.left, bb.top, bb.right, bb.bottom);
            }
        });
        return ordered;
    }

    static int[] computeScrollSwipe(int width, int height, String direction, int requestedDurationMs) {
        String dir = safeTrim(direction).toLowerCase(Locale.ROOT);
        int w = width > 0 ? width : 1080;
        int h = height > 0 ? height : 2340;
        int dur = Math.max(180, Math.min(5000, requestedDurationMs));
        int[] ySpan = computeAxisSpan(h);
        int[] xSpan = computeAxisSpan(w);
        int cx = Math.max(1, Math.min(Math.max(1, w - 2), w / 2));
        int cy = Math.max(1, Math.min(Math.max(1, h - 2), h / 2));
        switch (dir) {
            case "down":
                return new int[]{cx, ySpan[1], cx, ySpan[0], dur};
            case "up":
                return new int[]{cx, ySpan[0], cx, ySpan[1], dur};
            case "right":
                return new int[]{xSpan[1], cy, xSpan[0], cy, dur};
            case "left":
                return new int[]{xSpan[0], cy, xSpan[1], cy, dur};
            default:
                throw new IllegalArgumentException("Invalid scroll direction: " + direction);
        }
    }

    private static int[] computeAxisSpan(int dim) {
        if (dim <= 3) {
            throw new IllegalArgumentException("Display dimension too small for scroll swipe: " + dim);
        }
        int maxCoord = Math.max(1, dim - 2);
        int usable = Math.max(1, maxCoord - 1);
        int span = Math.min(usable, Math.max(120, (int) Math.round(dim * 0.50)));
        int low = Math.max(1, (dim - span) / 2);
        int high = Math.min(maxCoord, low + span);
        if (high <= low) {
            low = 1;
            high = maxCoord;
        }
        return new int[]{low, high};
    }

    static int[] extractCenterFromBounds(Map<String, Object> node) {
        if (node == null) return null;
        Object raw = node.get("bounds");
        if (!(raw instanceof List)) return null;
        List<?> b = (List<?>) raw;
        if (b.size() != 4) return null;
        long[] v = new long[4];
        for (int i = 0; i < 4; i++) {
            Object item = b.get(i);
            if (!(item instanceof Number)) return null;
            double d = ((Number) item).doubleValue();
            if (!Double.isFinite(d) || d < 0.0 || d > Integer.MAX_VALUE) return null;
            v[i] = Math.round(d);
        }
        if (v[2] <= v[0] || v[3] <= v[1]) return null;
        long cx = v[0] + (v[2] - v[0]) / 2L;
        long cy = v[1] + (v[3] - v[1]) / 2L;
        if (cx < 0L || cy < 0L || cx > Integer.MAX_VALUE || cy > Integer.MAX_VALUE) return null;
        return new int[]{(int) cx, (int) cy};
    }

    private static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }

    private static String nodeStr(Map<String, Object> node, String key) {
        Object v = node.get(key);
        return v instanceof String ? ((String) v).trim() : "";
    }

    private static String firstNonEmpty(String... vals) {
        for (String v : vals) {
            if (v != null && !v.isEmpty()) return v;
        }
        return "";
    }

    static final int MAX_PROCESS_OUTPUT_BYTES = 262_144;

    private static ProcResult execProcessResult(List<String> argv, long timeoutMs) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(argv);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        InputStream stdout = p.getInputStream();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        Thread reader = new Thread(() -> {
            byte[] buf = new byte[4096];
            try {
                int n;
                while ((n = stdout.read(buf)) != -1) {
                    synchronized (baos) {
                        int remaining = MAX_PROCESS_OUTPUT_BYTES - baos.size();
                        if (remaining > 0) {
                            baos.write(buf, 0, Math.min(n, remaining));
                        }
                    }
                }
            } catch (Exception ignored) {
            } finally {
                try {
                    stdout.close();
                } catch (Exception ignored) {
                }
            }
        }, "chaos-proc-drain");
        reader.setDaemon(true);
        reader.start();
        boolean finished;
        try {
            finished = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            p.destroyForcibly();
            try {
                stdout.close();
            } catch (Exception ignored) {
            }
            reader.interrupt();
            try {
                reader.join(500L);
            } catch (InterruptedException ignored) {
            }
            try {
                p.waitFor(500L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            Thread.currentThread().interrupt();
            throw ie;
        }
        if (!finished) {
            p.destroyForcibly();
            try {
                stdout.close();
            } catch (Exception ignored) {
            }
            reader.interrupt();
            try {
                reader.join(500L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            try {
                p.waitFor(500L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            final String captured;
            synchronized (baos) {
                captured = new String(baos.toByteArray(), StandardCharsets.UTF_8);
            }
            return new ProcResult(-1, true, captured);
        }
        try {
            reader.join(1_000L);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        } finally {
            try {
                stdout.close();
            } catch (Exception ignored) {
            }
        }
        final String captured;
        synchronized (baos) {
            captured = new String(baos.toByteArray(), StandardCharsets.UTF_8);
        }
        return new ProcResult(p.exitValue(), false, captured);
    }

    private static String execProcess(List<String> argv, long timeoutMs) throws Exception {
        return execProcessResult(argv, timeoutMs).output;
    }

    private static String mapKeyCode(String name) {
        String clean = name == null ? "" : name.trim().toUpperCase(Locale.ROOT);
        if (clean.startsWith("KEYCODE_")) {
            clean = clean.substring("KEYCODE_".length());
        }
        switch (clean) {
            case "BACK": return "4";
            case "HOME": return "3";
            case "ENTER": return "66";
            case "DEL":
            case "BACKSPACE": return "67";
            case "FORWARD_DEL": return "112";
            case "APP_SWITCH":
            case "RECENTS": return "187";
            case "TAB": return "61";
            case "ESCAPE":
            case "ESC": return "111";
            case "SEARCH": return "84";
            case "SPACE": return "62";
            case "PASTE": return "279";
            case "COPY": return "278";
            case "CUT": return "277";
            case "F5": return "135";
            case "MOVE_HOME": return "122";
            case "MOVE_END": return "123";
            case "DPAD_UP": return "19";
            case "DPAD_DOWN": return "20";
            case "DPAD_LEFT": return "21";
            case "DPAD_RIGHT": return "22";
            case "DPAD_CENTER": return "23";
            case "PAGE_UP": return "92";
            case "PAGE_DOWN": return "93";
            default:
                if (clean.length() == 1) {
                    char ch = clean.charAt(0);
                    if (ch >= 'A' && ch <= 'Z') {
                        return String.valueOf(KeyEvent.KEYCODE_A + (ch - 'A'));
                    }
                    if (ch >= '0' && ch <= '9') {
                        return String.valueOf(KeyEvent.KEYCODE_0 + (ch - '0'));
                    }
                }
                if (!clean.matches("^\\d{1,4}$")) {
                    throw new IllegalArgumentException("Unsupported keycode: " + name);
                }
                return String.valueOf(Integer.parseInt(clean));
        }
    }

    private boolean isRootActivityOnDisplay(int displayId) {
        String fg = queryForegroundPackageOnDisplay(displayId);
        String fgLow = fg == null ? "" : fg.trim().toLowerCase(Locale.ROOT);
        Set<String> dynLaunchers = queryLauncherPackages();
        boolean isHome = dynLaunchers.isEmpty()
                ? isLauncherPackage(fgLow)
                : isLauncherPackage(fgLow, dynLaunchers);
        return fgLow.isEmpty() || isHome || "com.android.systemui".equals(fgLow);
    }

    private static int parseKeyModifiersMetaState(JSONObject obj, boolean forceCtrl) {
        int meta = forceCtrl ? (KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON) : 0;
        if (obj == null) {
            return meta;
        }
        Object raw = obj.has("modifiers") ? obj.opt("modifiers") : obj.opt("meta");
        List<String> tokens = new ArrayList<>();
        if (raw instanceof JSONArray) {
            JSONArray arr = (JSONArray) raw;
            for (int i = 0; i < arr.length(); i++) {
                String t = arr.optString(i, "").trim();
                if (!t.isEmpty()) tokens.add(t);
            }
        } else if (raw instanceof String) {
            String s = ((String) raw).trim();
            if (!s.isEmpty()) {
                for (String p : s.split("[,+\\s]+")) {
                    if (!p.trim().isEmpty()) tokens.add(p.trim());
                }
            }
        }
        for (String tok : tokens) {
            String up = tok.toUpperCase(Locale.ROOT);
            if ("CTRL".equals(up) || "CONTROL".equals(up)) {
                meta |= KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON;
            } else if ("SHIFT".equals(up)) {
                meta |= KeyEvent.META_SHIFT_ON | KeyEvent.META_SHIFT_LEFT_ON;
            } else if ("ALT".equals(up)) {
                meta |= KeyEvent.META_ALT_ON | KeyEvent.META_ALT_LEFT_ON;
            } else if ("META".equals(up)) {
                meta |= KeyEvent.META_META_ON | KeyEvent.META_META_LEFT_ON;
            } else {
                throw new IllegalArgumentException("Unsupported key modifier: " + tok);
            }
        }
        return meta;
    }

    private boolean injectKeyWithModifiers(int displayId, int keyCode, int metaState) throws Exception {
        if (metaState == 0) {
            ProcResult pr = execProcessResult(Arrays.asList(
                    "/system/bin/input", "-d", String.valueOf(displayId), "keyevent", String.valueOf(keyCode)), 6_000L);
            return !pr.timedOut && pr.exitCode == 0;
        }
        int imStatus = tryInjectKeyEventViaInputManager(displayId, keyCode, metaState);
        if (imStatus == 1) {
            return true;
        }
        if (imStatus == -1) {
            // ACTION_DOWN already reached InputManager; never double-inject via shell fallback.
            return false;
        }
        List<String> argv = new ArrayList<>();
        argv.add("/system/bin/input");
        argv.add("-d");
        argv.add(String.valueOf(displayId));
        argv.add("keycombination");
        if ((metaState & KeyEvent.META_CTRL_ON) != 0) argv.add(String.valueOf(KeyEvent.KEYCODE_CTRL_LEFT));
        if ((metaState & KeyEvent.META_SHIFT_ON) != 0) argv.add(String.valueOf(KeyEvent.KEYCODE_SHIFT_LEFT));
        if ((metaState & KeyEvent.META_ALT_ON) != 0) argv.add(String.valueOf(KeyEvent.KEYCODE_ALT_LEFT));
        if ((metaState & KeyEvent.META_META_ON) != 0) argv.add(String.valueOf(KeyEvent.KEYCODE_META_LEFT));
        argv.add(String.valueOf(keyCode));
        ProcResult pr = execProcessResult(argv, 6_000L);
        return !pr.timedOut && pr.exitCode == 0;
    }

    /**
     * Inject a KeyEvent DOWN+UP pair via InputManagerGlobal (API 34+) or InputManager (API 31-33).
     * Returns 1 on full success, 0 if unavailable before any event was injected, or -1 if DOWN
     * succeeded and UP failed (after sending a best-effort recovery UP).
     */
    private int tryInjectKeyEventViaInputManager(int displayId, int keyCode, int metaState) {
        Object im = null;
        Class<?> imCls = null;
        for (String clsName : new String[]{
                "android.hardware.input.InputManagerGlobal",
                "android.hardware.input.InputManager"
        }) {
            try {
                Class<?> candidate = Class.forName(clsName);
                Object inst = candidate.getMethod("getInstance").invoke(null);
                if (inst != null) {
                    imCls = candidate;
                    im = inst;
                    break;
                }
            } catch (Throwable ignored) {
            }
        }
        if (im == null || imCls == null) {
            return 0;
        }
        boolean downSent = false;
        try {
            Method inject = imCls.getMethod("injectInputEvent", android.view.InputEvent.class, int.class);
            Method setDisplayId = android.view.InputEvent.class.getMethod("setDisplayId", int.class);
            long now = SystemClock.uptimeMillis();
            KeyEvent down = new KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0, metaState,
                    -1, 0, 0, android.view.InputDevice.SOURCE_KEYBOARD);
            KeyEvent up = new KeyEvent(now, now + 10L, KeyEvent.ACTION_UP, keyCode, 0, metaState,
                    -1, 0, 0, android.view.InputDevice.SOURCE_KEYBOARD);
            setDisplayId.invoke(down, displayId);
            setDisplayId.invoke(up, displayId);
            Object okDown = inject.invoke(im, down, 2);
            if (!Boolean.TRUE.equals(okDown)) {
                return 0;
            }
            downSent = true;
            Object okUp = inject.invoke(im, up, 2);
            if (Boolean.TRUE.equals(okUp)) {
                return 1;
            }
            try {
                inject.invoke(im, up, 0);
            } catch (Throwable ignored) {
            }
            return -1;
        } catch (Throwable ignored) {
            return downSent ? -1 : 0;
        }
    }

    private static String sha256HexUtf8(byte[] data) {
        try {
            byte[] dig = MessageDigest.getInstance("SHA-256").digest(data);
            return SealedConfig.toLowerHex(dig);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private JSONObject setClipboardPayloadSafe(
            String text,
            int utf8Bytes,
            String sha256Hex,
            boolean sensitive,
            boolean verify
    ) throws Exception {
        synchronized (CLIPBOARD_LOCK) {
            if (shellCtx == null) {
                return errWithCode("clipboard.set", "CLIPBOARD_UNAVAILABLE", "Shell context unavailable");
            }
            if (isDeviceLockedSafe(shellCtx)) {
                return errWithCode("clipboard.set", "DEVICE_LOCKED",
                        "Device is locked; refusing clipboard write.");
            }
            ClipboardManager cm = (ClipboardManager) shellCtx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) {
                return errWithCode("clipboard.set", "CLIPBOARD_UNAVAILABLE", "ClipboardManager unavailable");
            }
            ClipData clip = ClipData.newPlainText("chaos_clipboard", text);
            boolean sensitiveFlagApplied = false;
            if (sensitive && Build.VERSION.SDK_INT >= 33) {
                PersistableBundle extras = new PersistableBundle();
                extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                clip.getDescription().setExtras(extras);
                sensitiveFlagApplied = true;
            }
            cm.setPrimaryClip(clip);
            Object verifiedVal = JSONObject.NULL;
            if (verify && canReadClipboardOp(shellCtx)) {
                try {
                    ClipData readBack = cm.getPrimaryClip();
                    if (readBack != null && readBack.getItemCount() > 0) {
                        CharSequence cs = readBack.getItemAt(0).getText();
                        if (cs != null) {
                            String readSha = sha256HexUtf8(cs.toString().getBytes(StandardCharsets.UTF_8));
                            verifiedVal = Boolean.valueOf(sha256Hex.equals(readSha));
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "clipboard.set")
                    .put("bytes", utf8Bytes)
                    .put("chars", text.length())
                    .put("sha256", sha256Hex)
                    .put("sensitive", sensitive)
                    .put("sensitive_flag_applied", sensitiveFlagApplied)
                    .put("verified", verifiedVal);
        }
    }

    private int queryBottomGestureInsetPx(int displayId, int dpi) {
        if (displayId != 0) {
            // Isolated VirtualDisplays use their own DPI-scaled gesture inset heuristic rather than Display 0's WindowMetrics.
            return ChromeVirtualDisplayHelper.defaultBottomGestureInsetPx(dpi);
        }
        try {
            if (shellCtx != null && Build.VERSION.SDK_INT >= 30) {
                WindowManager wm = (WindowManager) shellCtx.getSystemService(Context.WINDOW_SERVICE);
                if (wm != null) {
                    WindowMetrics metrics = wm.getCurrentWindowMetrics();
                    WindowInsets wi = metrics.getWindowInsets();
                    Insets nav = wi.getInsetsIgnoringVisibility(
                            WindowInsets.Type.navigationBars() | WindowInsets.Type.systemGestures());
                    if (nav != null && nav.bottom > 0) {
                        return nav.bottom;
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return ChromeVirtualDisplayHelper.defaultBottomGestureInsetPx(dpi);
    }

    private boolean navigateActiveChromeTabViaAddressBar(int displayId, String uri, OwnerPolicy ownerPolicy) {
        try {
            if (!injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_L,
                    KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON)) {
                return false;
            }
            Thread.sleep(100L);
            boolean uriSensitive = TextInsertPolicy.containsSensitive(uri);
            JSONObject pasteRes = pasteViaClipboardKeyChord(displayId, uri, true, uriSensitive, true, ownerPolicy);
            if (!pasteRes.optBoolean("ok", false)) {
                return false;
            }
            Thread.sleep(80L);
            return injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_ENTER, 0);
        } catch (Throwable ignored) {
            return false;
        }
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> snapshotTreeNodesAsMaps(int displayId) {
        try {
            JSONObject tree = buildCompactTree(displayId, 120, null, "px");
            Object parsed = ShaftMcpMobileAdapter.MiniJson.parse(tree.toString());
            if (parsed instanceof Map) {
                Object nodes = ((Map<String, Object>) parsed).get("nodes");
                if (nodes instanceof List) {
                    return (List<Map<String, Object>>) nodes;
                }
            }
        } catch (Throwable ignored) {
        }
        return Collections.emptyList();
    }

    private JSONObject executeChromeVirtualDisplayAction(int displayId, String chromeAction) throws Exception {
        pulseIfManaged(displayId);
        int[] metrics = queryDisplayMetrics(displayId);
        int width = metrics[0];
        int height = metrics[1];
        int dpi = metrics[2];
        int bottomInset = queryBottomGestureInsetPx(displayId, dpi);
        int safetyMargin = ChromeVirtualDisplayHelper.defaultSafetyMarginPx(dpi);
        List<Map<String, Object>> nodes = snapshotTreeNodesAsMaps(displayId);

        if ("desktop_site_status".equals(chromeAction)) {
            Boolean state = ChromeVirtualDisplayHelper.detectDesktopSiteStateFromNodes(nodes);
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "deeplink")
                    .put("display_id", displayId)
                    .put("chrome_action", chromeAction)
                    .put("desktop_site_enabled", state == null ? JSONObject.NULL : state)
                    .put("visible_in_tree", state != null);
        }

        if ("focus_url_bar".equals(chromeAction)) {
            int[] target = ChromeVirtualDisplayHelper.findToolbarNodeCenter(
                    nodes, "url_bar", height, bottomInset, 0, safetyMargin);
            if (target != null) {
                execTap(displayId, target[0], target[1]);
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", "deeplink")
                        .put("display_id", displayId)
                        .put("chrome_action", chromeAction)
                        .put("method", "a11y_node")
                        .put("tap", new JSONArray().put(target[0]).put(target[1]));
            }
            boolean focusedOk = injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_L,
                    KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON);
            if (!focusedOk) {
                return errWithCode("deeplink", "KEY_INJECT_FAILED",
                        "Failed to dispatch Ctrl+L address bar focus on display " + displayId);
            }
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "deeplink")
                    .put("display_id", displayId)
                    .put("chrome_action", chromeAction)
                    .put("method", "ctrl_l");
        }

        if ("tab_switcher".equals(chromeAction) || "menu".equals(chromeAction)) {
            int[] target = ChromeVirtualDisplayHelper.findToolbarNodeCenter(
                    nodes, chromeAction, height, bottomInset, 0, safetyMargin);
            String method = "a11y_node";
            if (target == null) {
                target = ChromeVirtualDisplayHelper.fallbackToolbarTarget(
                        chromeAction, width, height, bottomInset, 0, safetyMargin);
                method = "inset_safe_fallback";
            }
            execTap(displayId, target[0], target[1]);
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "deeplink")
                    .put("display_id", displayId)
                    .put("chrome_action", chromeAction)
                    .put("method", method)
                    .put("bottom_gesture_inset_px", bottomInset)
                    .put("tap", new JSONArray().put(target[0]).put(target[1]));
        }

        if ("desktop_site_toggle".equals(chromeAction)
                || "desktop_site_enable".equals(chromeAction)
                || "desktop_site_disable".equals(chromeAction)) {
            Boolean current = ChromeVirtualDisplayHelper.detectDesktopSiteStateFromNodes(nodes);
            boolean openedMenu = false;
            if (current == null) {
                int[] menuPt = ChromeVirtualDisplayHelper.findToolbarNodeCenter(
                        nodes, "menu", height, bottomInset, 0, safetyMargin);
                if (menuPt == null) {
                    menuPt = ChromeVirtualDisplayHelper.fallbackToolbarTarget(
                            "menu", width, height, bottomInset, 0, safetyMargin);
                }
                execTap(displayId, menuPt[0], menuPt[1]);
                openedMenu = true;
                Thread.sleep(300L);
                nodes = snapshotTreeNodesAsMaps(displayId);
                current = ChromeVirtualDisplayHelper.detectDesktopSiteStateFromNodes(nodes);
            }
            int[] itemPt = ChromeVirtualDisplayHelper.findToolbarNodeCenter(
                    nodes, "desktop_site", height, bottomInset, 0, safetyMargin);
            if (itemPt == null) {
                boolean menuDismissed = openedMenu && safeDismissChromeMenu(displayId);
                return errWithCode("deeplink", "DESKTOP_SITE_ITEM_NOT_FOUND",
                        "Chrome Desktop site menu item not visible on display " + displayId)
                        .put("menu_dismissed", menuDismissed);
            }
            if (current == null
                    && ("desktop_site_enable".equals(chromeAction) || "desktop_site_disable".equals(chromeAction))) {
                boolean menuDismissed = openedMenu && safeDismissChromeMenu(displayId);
                return errWithCode("deeplink", "DESKTOP_SITE_STATE_UNKNOWN",
                        "Chrome Desktop site checkbox state unavailable; refusing blind toggle.")
                        .put("menu_dismissed", menuDismissed);
            }
            boolean wantToggle = "desktop_site_toggle".equals(chromeAction)
                    || ("desktop_site_enable".equals(chromeAction) && !Boolean.TRUE.equals(current))
                    || ("desktop_site_disable".equals(chromeAction) && Boolean.TRUE.equals(current));
            boolean menuDismissed = false;
            if (wantToggle) {
                execTap(displayId, itemPt[0], itemPt[1]);
                Thread.sleep(200L);
            } else if (openedMenu) {
                menuDismissed = safeDismissChromeMenu(displayId);
            }
            Boolean after = current == null ? null : (wantToggle ? Boolean.valueOf(!current) : current);
            JSONObject desktopOut = new JSONObject()
                    .put("ok", true)
                    .put("cmd", "deeplink")
                    .put("display_id", displayId)
                    .put("chrome_action", chromeAction)
                    .put("toggled", wantToggle)
                    .put("desktop_site_enabled", after == null ? JSONObject.NULL : after);
            if (openedMenu && !wantToggle) {
                desktopOut.put("menu_dismissed", menuDismissed);
            }
            return desktopOut;
        }

        return errWithCode("deeplink", "PAYLOAD_INVALID", "Unsupported chrome_action: " + chromeAction);
    }

    // -------------------------------------------------------------------------
    // Per-display UiAutomation Compact Tree & Unicode Text Injection
    // -------------------------------------------------------------------------

    private interface WindowWork<T> {
        T run(List<AccessibilityWindowInfo> windows) throws Exception;
    }

    private <T> T withDisplayWindows(int displayId, WindowWork<T> work) throws Exception {
        HandlerThread ht = new HandlerThread("chaoscontrol-uiauto");
        ht.start();
        UiAutomation uia = createUiAutomation(ht.getLooper(), shellCtx);
        try {
            Method connect = UiAutomation.class.getDeclaredMethod("connect", int.class);
            connect.setAccessible(true);
            connect.invoke(uia, DONT_SUPPRESS_A11Y);

            AccessibilityServiceInfo info = uia.getServiceInfo();
            if (info != null) {
                info.flags |= AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
                        | AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS
                        | AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS;
                uia.setServiceInfo(info);
            }
            try {
                uia.waitForIdle(80L, 900L);
            } catch (Exception ignored) {
            }
            SparseArray<List<AccessibilityWindowInfo>> all = uia.getWindowsOnAllDisplays();
            return work.run(all.get(displayId));
        } finally {
            try {
                Method disconnect = UiAutomation.class.getDeclaredMethod("disconnect");
                disconnect.setAccessible(true);
                disconnect.invoke(uia);
            } catch (Throwable ignored) {
            }
            ht.quitSafely();
        }
    }

    private static String findForegroundPackage(List<AccessibilityWindowInfo> windows) {
        if (windows == null) {
            return "";
        }
        for (AccessibilityWindowInfo w : windows) {
            if (w.getType() == AccessibilityWindowInfo.TYPE_APPLICATION) {
                AccessibilityNodeInfo root = w.getRoot();
                if (root != null && root.getPackageName() != null) {
                    return root.getPackageName().toString();
                }
            }
        }
        return "";
    }

    private String queryForegroundPackageOnDisplay(int displayId) {
        try {
            return withDisplayWindows(displayId, ChaosBgUserService::findForegroundPackage);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "queryForegroundPackageOnDisplay(" + displayId + ") failed: " + t.getClass().getSimpleName());
            return null;
        }
    }

    private Boolean queryHasWindowForPackage(int displayId, String pkgOnly) {
        if (pkgOnly == null || pkgOnly.isEmpty()) {
            return Boolean.FALSE;
        }
        try {
            return withDisplayWindows(displayId, windows -> {
                if (windows == null) {
                    return Boolean.FALSE;
                }
                for (AccessibilityWindowInfo w : windows) {
                    if (w.getType() != AccessibilityWindowInfo.TYPE_APPLICATION) {
                        continue;
                    }
                    AccessibilityNodeInfo root = w.getRoot();
                    if (root != null && root.getPackageName() != null
                            && pkgOnly.equals(root.getPackageName().toString())) {
                        return Boolean.TRUE;
                    }
                }
                return Boolean.FALSE;
            });
        } catch (Throwable t) {
            Log.w(LOG_TAG, "queryHasWindowForPackage(" + displayId + ") failed: " + t.getClass().getSimpleName());
            return null;
        }
    }

    private Boolean waitForPackageWindowOnDisplay(int displayId, String pkgOnly, int attempts, long pollMs) {
        boolean sawQueryFailure = false;
        for (int i = 0; i < attempts; i++) {
            Boolean present = queryHasWindowForPackage(displayId, pkgOnly);
            if (Boolean.TRUE.equals(present)) {
                return Boolean.TRUE;
            }
            if (present == null) {
                sawQueryFailure = true;
            }
            if (i + 1 < attempts) {
                try {
                    Thread.sleep(pollMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return null;
                }
            }
        }
        return sawQueryFailure ? null : Boolean.FALSE;
    }

    private static final class NoFrameRenderedException extends IllegalStateException {
        final int displayId;

        NoFrameRenderedException(int displayId) {
            super("No frame rendered on background display " + displayId + " yet; launch an app first.");
            this.displayId = displayId;
        }
    }

    private static final class DisplayGroup0AsleepException extends IllegalStateException {
        final int mainDisplayState;

        DisplayGroup0AsleepException(int displayId, int mainDisplayState) {
            super("Background display " + displayId + " shares display_group 0 while main Display 0 is asleep (state=" + mainDisplayState + ").");
            this.mainDisplayState = mainDisplayState;
        }
    }

    static String checkDisplayGroup0Awake(int displayGroupId, int mainDisplayState) {
        return (displayGroupId == 0 && mainDisplayState >= 0 && mainDisplayState != DISPLAY_STATE_ON)
                ? "DISPLAY_GROUP_0_ASLEEP"
                : null;
    }

    static boolean shouldPulseKeepalive(int displayGroupId) {
        return displayGroupId > 0;
    }

    static boolean shouldAttemptForceMoveRecovery(
            int displayId,
            boolean forceMove,
            boolean sawTrampolineWarning,
            boolean hasWindowOnTargetDisplay,
            boolean foregroundOnMainDisplay) {
        if (displayId == 0 || foregroundOnMainDisplay) {
            return false;
        }
        return sawTrampolineWarning || (forceMove && !hasWindowOnTargetDisplay);
    }

    static boolean isPostRecoveryConfirmed(boolean launchSucceeded, Boolean windowOnTarget) {
        return launchSucceeded && Boolean.TRUE.equals(windowOnTarget);
    }

    private JSONObject buildCompactTree(int displayId, int maxNodes) throws Exception {
        return buildCompactTree(displayId, maxNodes, null, "px");
    }

    private JSONObject buildCompactTree(int displayId, int maxNodes, String[] fgPkgOut) throws Exception {
        return buildCompactTree(displayId, maxNodes, fgPkgOut, "px");
    }

    private JSONObject buildCompactTree(int displayId, int maxNodes, String[] fgPkgOut, String rawCoordSpace) throws Exception {
        final String coordSpace = AndroidTreeCompact.normalizeCoordSpace(rawCoordSpace);
        final int[] metrics = queryDisplayMetrics(displayId);
        return withDisplayWindows(displayId, windows -> {
            if (fgPkgOut != null && fgPkgOut.length > 0) {
                fgPkgOut[0] = findForegroundPackage(windows);
            }
            boolean keyboardVisible = false;
            List<AndroidTreeCompact.NodeSnapshot> collected = new ArrayList<>();
            List<int[]> appWindowBounds = new ArrayList<>();
            int[] totalVisited = {0};
            int[] labeledCount = {0};

            if (windows != null) {
                List<AccessibilityWindowInfo> orderedWindows = canonicalWindowRoots(windows);
                for (AccessibilityWindowInfo win : orderedWindows) {
                    if (win == null) continue;
                    if (win.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                        keyboardVisible = true;
                        continue;
                    }
                    AccessibilityNodeInfo root = win.getRoot();
                    if (root != null) {
                        int zOrder = win.getLayer();
                        String rootPkg = root.getPackageName() == null ? "" : root.getPackageName().toString().trim();
                        // AccessibilityWindowInfo does not expose compositor alpha, so translucent bottom sheets,
                        // dialogs, and scrims cannot be distinguished from opaque windows. Annotate lower-zOrder
                        // nodes as possibly_occluded instead of destructively dropping them (avoids false ELEMENT_NOT_FOUND).
                        if (win.getType() == AccessibilityWindowInfo.TYPE_APPLICATION
                                && root.isVisibleToUser()
                                && appWindowBounds.size() < AndroidTreeCompact.MAX_OCCLUDERS) {
                            Rect wb = new Rect();
                            win.getBoundsInScreen(wb);
                            if (wb.right > wb.left && wb.bottom > wb.top) {
                                appWindowBounds.add(new int[]{wb.left, wb.top, wb.right, wb.bottom, zOrder});
                            }
                        }
                        JSONArray rawItems = new JSONArray();
                        collectCompactNodes(root, rootPkg, 0, maxNodes * 2, rawItems, totalVisited, labeledCount);
                        for (int j = 0; j < rawItems.length(); j++) {
                            JSONObject raw = rawItems.optJSONObject(j);
                            if (raw != null) {
                                collected.add(jsonItemToSnapshot(raw, zOrder));
                            }
                        }
                    }
                }
            }

            collected.sort((a, b) -> Integer.compare(b.zOrder, a.zOrder));
            List<AndroidTreeCompact.NodeSnapshot> culled = AndroidTreeCompact.cullOccluded(collected);
            List<AndroidTreeCompact.NodeSnapshot> deduped = AndroidTreeCompact.withoutRepeats(culled);
            List<AndroidTreeCompact.NodeSnapshot> ordered = AndroidTreeCompact.sortRowOrder(deduped);
            AndroidTreeCompact.TreeSignature sig = AndroidTreeCompact.TreeSignature.compute(ordered);

            JSONArray items = new JSONArray();
            int limit = Math.min(maxNodes, ordered.size());
            for (int i = 0; i < limit; i++) {
                AndroidTreeCompact.NodeSnapshot sn = ordered.get(i);
                int[] cb = AndroidTreeCompact.convertBounds(
                        sn.left, sn.top, sn.right, sn.bottom, metrics[0], metrics[1], metrics[2], coordSpace);
                JSONObject item = new JSONObject();
                item.put("ref", "@n" + (i + 1));
                item.put("class", sn.cls);
                if (!sn.pkg.isEmpty()) item.put("package", sn.pkg);
                item.put("center", new JSONArray().put((cb[0] + cb[2]) / 2).put((cb[1] + cb[3]) / 2));
                item.put("bounds", new JSONArray().put(cb[0]).put(cb[1]).put(cb[2]).put(cb[3]));
                if (AndroidTreeCompact.isOverlappedByHigherZWindow(sn, appWindowBounds)) {
                    item.put("possibly_occluded", true);
                }
                if (sn.flags.contains("password")) item.put("password", true);
                if (!sn.flags.contains("enabled")) item.put("enabled", false);
                if (!sn.text.isEmpty()) item.put("text", sn.text);
                if (!sn.desc.isEmpty()) item.put("desc", sn.desc);
                if (!sn.hint.isEmpty()) item.put("hint", sn.hint);
                if (!sn.id.isEmpty()) {
                    item.put("id", sn.id.contains(":id/") ? sn.id.substring(sn.id.indexOf(":id/") + 4) : sn.id);
                    if (sn.id.contains(":id/")) {
                        item.put("resource_id", sn.id);
                    }
                }
                if (sn.selected) item.put("selected", true);
                item.put("checked", sn.checkedState);
                JSONArray cleanFlags = new JSONArray();
                for (String fl : sn.flags) {
                    if (!"password".equals(fl)) {
                        cleanFlags.put(fl);
                    }
                }
                item.put("flags", cleanFlags);
                items.put(item);
            }

            String quality;
            if (labeledCount[0] >= 4) {
                quality = "adequate";
            } else if (items.length() > 0) {
                quality = "partial";
            } else {
                quality = "empty_or_canvas";
            }

            return new JSONObject()
                    .put("tree_quality", quality)
                    .put("coord_space", coordSpace)
                    .put("keyboard_visible", keyboardVisible)
                    .put("tree_signature", sig.sha256Hex)
                    .put("total_xml_nodes", totalVisited[0])
                    .put("returned_nodes", items.length())
                    .put("nodes", items);
        });
    }

    @SuppressWarnings("deprecation")
    private static boolean legacyIsChecked(AccessibilityNodeInfo n) {
        return n.isChecked();
    }

    static String readTriStateChecked(AccessibilityNodeInfo n) {
        if (n == null) {
            return "none";
        }
        boolean legacyChecked = legacyIsChecked(n);
        boolean checkable = n.isCheckable();
        try {
            Method getChecked = AccessibilityNodeInfo.class.getMethod("getChecked");
            Object val = getChecked.invoke(n);
            if (val instanceof Integer) {
                return AndroidTreeCompact.triStateCheckedFromCode((Integer) val, legacyChecked, checkable);
            }
        } catch (Throwable ignored) {
            // API < 36 fallback to legacy boolean checked/checkable.
        }
        return AndroidTreeCompact.triStateChecked(Boolean.valueOf(legacyChecked), checkable);
    }

    static boolean isEditableNode(AccessibilityNodeInfo n) {
        if (n == null) {
            return false;
        }
        CharSequence cls = n.getClassName();
        return n.isEditable() || (cls != null && cls.toString().contains("EditText"));
    }

    private static AndroidTreeCompact.NodeSnapshot jsonItemToSnapshot(JSONObject raw, int zOrder) {
        JSONArray b = raw.optJSONArray("bounds");
        int l = b != null ? b.optInt(0, 0) : 0;
        int t = b != null ? b.optInt(1, 0) : 0;
        int r = b != null ? b.optInt(2, 0) : 0;
        int bot = b != null ? b.optInt(3, 0) : 0;
        List<String> flags = new ArrayList<>();
        JSONArray fa = raw.optJSONArray("flags");
        if (fa != null) {
            for (int i = 0; i < fa.length(); i++) {
                flags.add(fa.optString(i, ""));
            }
        }
        if (raw.optBoolean("password", false) && !flags.contains("password")) {
            flags.add("password");
        }
        String resOrId = raw.optString("resource_id", raw.optString("id", ""));
        return new AndroidTreeCompact.NodeSnapshot(
                raw.optString("package", ""),
                raw.optString("class", ""),
                resOrId,
                raw.optString("text", ""),
                raw.optString("desc", ""),
                raw.optString("hint", ""),
                l, t, r, bot,
                flags,
                raw.optBoolean("selected", false),
                raw.optString("checked", "none"),
                false,
                zOrder
        );
    }

    private static void collectCompactNodes(
            AccessibilityNodeInfo n,
            String inheritedPkg,
            int depth,
            int maxNodes,
            JSONArray items,
            int[] totalVisited,
            int[] labeledCount) throws Exception {
        if (totalVisited[0]++ >= MAX_TREE_SCAN || depth > MAX_TREE_DEPTH || items.length() >= maxNodes) {
            return;
        }
        boolean isPw = n.isPassword();
        String rawText = n.getText() == null ? "" : n.getText().toString().trim();
        String rawDesc = n.getContentDescription() == null ? "" : n.getContentDescription().toString().trim();
        String rawHint = "";
        try {
            CharSequence hcs = n.getHintText();
            rawHint = hcs == null ? "" : hcs.toString();
        } catch (Throwable ignored) {
        }
        String text = rawText;
        String desc = rawDesc;
        String hint = AndroidTreeCompact.extractTextHint(rawHint, isPw);
        String resId = n.getViewIdResourceName() == null ? "" : n.getViewIdResourceName().trim();
        String rawPkg = n.getPackageName() == null ? "" : n.getPackageName().toString().trim();
        String pkg = rawPkg.isEmpty() ? safeTrim(inheritedPkg) : rawPkg;
        String clsFull = n.getClassName() == null ? "" : n.getClassName().toString();
        boolean clickable = n.isClickable();
        boolean editable = isEditableNode(n);
        boolean scrollable = n.isScrollable();
        boolean focused = n.isFocused();
        boolean selected = n.isSelected();
        String checkedState = readTriStateChecked(n);

        if (!text.isEmpty() || !desc.isEmpty() || !hint.isEmpty() || !resId.isEmpty()
                || clickable || editable || scrollable || focused || selected) {
            Rect b = new Rect();
            n.getBoundsInScreen(b);
            if (b.right > b.left && b.bottom > b.top) {
                String shortCls = clsFull.contains(".") ? clsFull.substring(clsFull.lastIndexOf('.') + 1) : clsFull;
                String shortId = resId.contains(":id/") ? resId.substring(resId.indexOf(":id/") + 4) : resId;
                JSONObject item = new JSONObject();
                item.put("ref", "@n" + (items.length() + 1));
                item.put("class", shortCls);
                if (!pkg.isEmpty()) item.put("package", pkg);
                item.put("center", new JSONArray().put((b.left + b.right) / 2).put((b.top + b.bottom) / 2));
                item.put("bounds", new JSONArray().put(b.left).put(b.top).put(b.right).put(b.bottom));
                if (isPw) item.put("password", true);
                if (!n.isEnabled()) item.put("enabled", false);
                if (!text.isEmpty()) item.put("text", isPw ? "[REDACTED_PASSWORD]" : text);
                if (!desc.isEmpty()) item.put("desc", isPw ? "[REDACTED_PASSWORD]" : desc);
                if (!hint.isEmpty()) item.put("hint", hint);
                if (!resId.isEmpty()) item.put("resource_id", resId);
                if (!shortId.isEmpty()) item.put("id", shortId);
                if (selected) item.put("selected", true);
                item.put("checked", checkedState);

                JSONArray flags = new JSONArray();
                if (clickable) flags.put("clickable");
                if (editable) flags.put("editable");
                if (scrollable) flags.put("scrollable");
                if (focused) flags.put("focused");
                if (selected) flags.put("selected");
                if ("true".equals(checkedState)) flags.put("checked");
                if ("mixed".equals(checkedState)) flags.put("checked_mixed");
                if (n.isEnabled()) flags.put("enabled");
                item.put("flags", flags);

                items.put(item);
                if (!text.isEmpty() || !desc.isEmpty() || !shortId.isEmpty()) {
                    labeledCount[0]++;
                }
            }
        }

        int count = n.getChildCount();
        for (int i = 0; i < count && items.length() < maxNodes; i++) {
            AccessibilityNodeInfo child = n.getChild(i);
            if (child != null) {
                collectCompactNodes(child, pkg, depth + 1, maxNodes, items, totalVisited, labeledCount);
            }
        }
    }

    private static final int MAX_EDITABLE_TREE_DEPTH = 28;

    private static void collectVisibleEditables(AccessibilityNodeInfo node, int depth, List<AccessibilityNodeInfo> out) {
        if (node == null || depth > MAX_EDITABLE_TREE_DEPTH || out.size() >= 16) {
            return;
        }
        if (node.isVisibleToUser() && node.isEnabled() && isEditableNode(node)) {
            out.add(node);
        }
        int cnt = node.getChildCount();
        for (int i = 0; i < cnt && out.size() < 16; i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            if (child != null) {
                collectVisibleEditables(child, depth + 1, out);
            }
        }
    }

    private static AccessibilityNodeInfo tryResolveFallbackEditable(
            List<AccessibilityWindowInfo> windows,
            String focusResourceId,
            boolean autoFocusSingle
    ) {
        if (windows == null || windows.isEmpty()) {
            return null;
        }
        List<AccessibilityNodeInfo> editables = new ArrayList<>();
        for (AccessibilityWindowInfo win : canonicalWindowRoots(windows)) {
            if (win == null || win.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue;
            }
            AccessibilityNodeInfo root = win.getRoot();
            if (root != null) {
                collectVisibleEditables(root, 0, editables);
            }
        }
        AccessibilityNodeInfo chosen = null;
        if (focusResourceId != null && !focusResourceId.isEmpty()) {
            for (AccessibilityNodeInfo cand : editables) {
                String rid = cand.getViewIdResourceName();
                if (rid != null && (rid.equals(focusResourceId) || rid.endsWith(":id/" + focusResourceId))) {
                    chosen = cand;
                    break;
                }
            }
        } else if (autoFocusSingle && editables.size() == 1) {
            chosen = editables.get(0);
        }
        if (chosen != null) {
            chosen.performAction(AccessibilityNodeInfo.ACTION_FOCUS);
        }
        return chosen;
    }

    private JSONObject injectFocusedUnicodeText(
            int displayId,
            String text,
            boolean replaceAll,
            boolean preferPaste,
            boolean submit
    ) throws Exception {
        return injectFocusedUnicodeText(
                displayId, text, replaceAll, preferPaste, preferPaste, true, submit, "", false, null, null, false);
    }

    static int[] parseNonNegativeFocusXy(JSONArray focusXy) {
        if (focusXy == null || focusXy.length() != 2) {
            return null;
        }
        Object rawX = focusXy.opt(0);
        Object rawY = focusXy.opt(1);
        if (!(rawX instanceof Number) || !(rawY instanceof Number)) {
            return null;
        }
        double dx = ((Number) rawX).doubleValue();
        double dy = ((Number) rawY).doubleValue();
        if (!Double.isFinite(dx) || !Double.isFinite(dy) || dx < 0.0 || dy < 0.0
                || dx != Math.rint(dx) || dy != Math.rint(dy)
                || dx > Integer.MAX_VALUE || dy > Integer.MAX_VALUE) {
            return null;
        }
        return new int[]{(int) dx, (int) dy};
    }

    private JSONObject injectFocusedUnicodeText(
            int displayId,
            String text,
            boolean replaceAll,
            boolean preferPaste,
            boolean fallbackKeyPaste,
            boolean preserveClipboard,
            boolean submit,
            String focusResourceId,
            boolean autoFocusSingle,
            JSONArray focusXy,
            OwnerPolicy ownerPolicy,
            boolean allowBlindWebViewReplace
    ) throws Exception {
        int[] parsedFocusXy = parseNonNegativeFocusXy(focusXy);
        if (parsedFocusXy != null) {
            boolean hasFocus = Boolean.TRUE.equals(withDisplayWindows(displayId, w -> findFocusedEditableExpanded(w) != null));
            if (!hasFocus) {
                execTap(displayId, parsedFocusXy[0], parsedFocusXy[1]);
                try {
                    Thread.sleep(120L);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
        }
        final boolean[] runSelectAllAndDelete = {false};
        JSONObject resOut = withDisplayWindows(displayId, windows -> {
            JSONObject res = new JSONObject().put("display_id", displayId);
            AccessibilityNodeInfo target = findFocusedEditableExpanded(windows);
            if (target == null && ((focusResourceId != null && !focusResourceId.isEmpty()) || autoFocusSingle)) {
                target = tryResolveFallbackEditable(windows, focusResourceId, autoFocusSingle);
            }
            if (target == null) {
                if (preferPaste && fallbackKeyPaste) {
                    // Conservatively mark clipboard sensitive when no accessibility node can confirm non-password focus.
                    JSONObject keyPasteRes = pasteViaClipboardKeyChord(
                            displayId, text, replaceAll, true, preserveClipboard, ownerPolicy);
                    if (keyPasteRes.optBoolean("ok", false) && submit) {
                        boolean enterOk = injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_ENTER, 0);
                        keyPasteRes.put("stage", TextInsertPolicy.STAGE_ENTER).put("submitted", enterOk);
                    }
                    return keyPasteRes;
                }
                if (!preferPaste && replaceAll) {
                    boolean hasWebView = hasWebViewContext(windows);
                    boolean imeVisible = hasInputMethodWindow(windows);
                    AccessibilityNodeInfo focusedInWebView = findFocusedInputInWebView(windows);
                    boolean hasFocusedInWebView = focusedInWebView != null;
                    boolean focusedSensitive = isFocusedInputSensitive(windows);
                    if (focusedSensitive) {
                        return res.put("ok", false)
                                .put("typed", false)
                                .put("committed", false)
                                .put("stage", TextInsertPolicy.STAGE_FOCUS)
                                .put("method", "none")
                                .put("reason", "Focused input looks sensitive/password; refusing blind Ctrl+A/DEL fallback.");
                    }
                    boolean needsWebViewSensitivityScan = (!hasFocusedInWebView && allowBlindWebViewReplace)
                            || (hasFocusedInWebView && isWebViewNode(focusedInWebView));
                    boolean focusedSubtreeSensitive = hasFocusedInWebView
                            && containsSensitiveNodeInWebView(focusedInWebView, true, 0, new int[]{0}, new int[]{0});
                    if (focusedSubtreeSensitive || (needsWebViewSensitivityScan && hasAnySensitiveNodeInWebView(windows))) {
                        return res.put("ok", false)
                                .put("typed", false)
                                .put("committed", false)
                                .put("stage", TextInsertPolicy.STAGE_FOCUS)
                                .put("method", "none")
                                .put("reason", "Sensitive/password node or hint detected inside WebView; "
                                        + "refusing blind Ctrl+A/DEL fallback.");
                    }
                    if (TextInsertPolicy.shouldUseSelectAllAndDeleteFallback(
                            true, false, hasWebView, imeVisible, hasFocusedInWebView, allowBlindWebViewReplace)) {
                        if (text.isEmpty() || (!TextInsertPolicy.containsSensitive(text) && isSafeAsciiImeText(text))) {
                            // Exit withDisplayWindows so UiAutomation disconnects before ownerPolicy queries windows.
                            runSelectAllAndDelete[0] = true;
                            return null;
                        }
                        return res.put("ok", false)
                                .put("typed", false)
                                .put("committed", false)
                                .put("stage", TextInsertPolicy.STAGE_FOCUS)
                                .put("method", "none")
                                .put("reason", "Refusing Ctrl+A/DEL before non-ASCII, spaced, '%', >256-char, or sensitive text without clipboard paste; "
                                        + "use ui.paste_text(replace_existing=true) or key(ctrl+a) + key(DEL).");
                    }
                    return res.put("ok", false)
                            .put("typed", false)
                            .put("committed", false)
                            .put("stage", TextInsertPolicy.STAGE_FOCUS)
                            .put("method", "none")
                            .put("reason", TextInsertPolicy.webViewReplaceFallbackDiagnostic(true, hasWebView, true));
                }
                return res.put("ok", false)
                        .put("typed", false)
                        .put("committed", false)
                        .put("stage", TextInsertPolicy.STAGE_FOCUS)
                        .put("method", "none")
                        .put("reason", "No editable field holds focus on display " + displayId);
            }

            boolean isPw = target.isPassword();
            boolean isEditable = isEditableNode(target);
            CharSequence hintCs = null;
            try {
                hintCs = target.getHintText();
            } catch (Throwable ignored) {
            }
            boolean hintSensitive = TextInsertPolicy.hintLooksSensitive(hintCs == null ? "" : hintCs.toString());
            boolean suppressVerify = isPw || hintSensitive;
            boolean isSensitive = suppressVerify || TextInsertPolicy.containsSensitive(text);
            boolean inserted = false;
            String usedMethod = "none";
            String pasteFailReason = "";

            for (String method : TextInsertPolicy.planMethods(isEditable, preferPaste)) {
                if ("set_text".equals(method)) {
                    final int lo;
                    final String merged;
                    if (replaceAll || !TextInsertPolicy.canRewrite(suppressVerify, isEditable)) {
                        lo = 0;
                        merged = text;
                    } else {
                        CharSequence cur = target.getText();
                        String before = (cur == null || target.isShowingHintText()) ? "" : cur.toString();
                        int s = target.getTextSelectionStart();
                        int e = target.getTextSelectionEnd();
                        if (s < 0 || e < 0 || s > before.length() || e > before.length()) {
                            s = before.length();
                            e = before.length();
                        }
                        lo = Math.min(s, e);
                        int hi = Math.max(s, e);
                        merged = before.substring(0, lo) + text + before.substring(hi);
                    }
                    Bundle args = new Bundle();
                    args.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, merged);
                    if (target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
                        int caret = replaceAll ? text.length() : (lo + text.length());
                        Bundle sel = new Bundle();
                        sel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, caret);
                        sel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, caret);
                        target.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, sel);
                        inserted = true;
                        usedMethod = "set_text";
                        break;
                    }
                } else if ("paste".equals(method)) {
                    PasteResult pr = pasteViaClipboard(target, text, isSensitive, suppressVerify, replaceAll);
                    if (pr.ok) {
                        inserted = true;
                        usedMethod = "paste";
                        break;
                    }
                    if (fallbackKeyPaste && ("ACTION_PASTE rejected".equals(pr.reason)
                            || pr.reason.startsWith("ACTION_SET_SELECTION rejected"))) {
                        JSONObject kp = pasteViaClipboardKeyChord(
                                displayId, text, replaceAll, isSensitive, preserveClipboard, ownerPolicy);
                        if (kp.optBoolean("ok", false)) {
                            inserted = true;
                            usedMethod = "clipboard_key_paste";
                            break;
                        }
                        String kpErr = kp.optString("error", "");
                        String kpCode = kp.optString("error_code", "");
                        if (!kpErr.isEmpty() || !kpCode.isEmpty()) {
                            pasteFailReason = (!kpCode.isEmpty() ? kpCode + ": " : "") + kpErr;
                            continue;
                        }
                    }
                    pasteFailReason = pr.reason;
                } else if ("ime".equals(method)) {
                    if (!isPw && !hintSensitive && !TextInsertPolicy.containsSensitive(text) && isSafeAsciiImeText(text)) {
                        ProcResult pr = execProcessResult(Arrays.asList(
                                "/system/bin/input", "-d", String.valueOf(displayId), "text", text), 6_000L);
                        if (!pr.timedOut && pr.exitCode == 0) {
                            inserted = true;
                            usedMethod = "ime";
                            break;
                        }
                    }
                }
            }

            boolean canVerify = !suppressVerify && target.refresh();
            CharSequence after = canVerify ? target.getText() : null;
            String afterStr = after == null ? "" : after.toString();
            boolean matched = canVerify && afterStr.contains(text);
            TextInsertPolicy.InsertOutcome outcome = TextInsertPolicy.evaluatePostInsert(
                    inserted, canVerify, matched, suppressVerify, afterStr, usedMethod);

            res.put("ok", outcome.ok)
                    .put("typed", inserted)
                    .put("committed", outcome.committed)
                    .put("outcome", outcome.outcome)
                    .put("stage", outcome.stage)
                    .put("method", outcome.method)
                    .put("verified", suppressVerify ? JSONObject.NULL : Boolean.valueOf(matched));
            if (!isSensitive) {
                res.put("value", TextInsertPolicy.redactEcho(outcome.value, false));
            }
            String reason = (!inserted && !pasteFailReason.isEmpty()) ? pasteFailReason : outcome.reason;
            if (!inserted && replaceAll && pasteFailReason.isEmpty()) {
                reason = "Focused editable target rejected replace text insertion (set_text/paste/ime); "
                        + "refusing blind Ctrl+A/DEL on existing target. Use ui.paste_text or send key(ctrl+a) + key(DEL) explicitly.";
            }
            if (!reason.isEmpty()) {
                res.put("reason", reason);
            }
            if (inserted && submit) {
                boolean imeEntered = performImeEnterOrFallback(displayId, target);
                res.put("stage", TextInsertPolicy.STAGE_ENTER).put("submitted", imeEntered);
            }
            return res;
        });
        if (runSelectAllAndDelete[0]) {
            return selectAllAndDeleteAndType(displayId, text, submit, ownerPolicy, "type");
        }
        return resOut;
    }

    private JSONObject pasteViaClipboardKeyChord(
            int displayId,
            String text,
            boolean selectAllFirst,
            boolean isSensitive,
            boolean preserveClipboard,
            OwnerPolicy ownerPolicy
    ) throws Exception {
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        String sha256Hex = sha256HexUtf8(utf8);
        synchronized (CLIPBOARD_LOCK) {
            if (shellCtx == null) {
                return errWithCode("ui.paste_text", "CLIPBOARD_UNAVAILABLE", "Shell context unavailable");
            }
            if (ownerPolicy != null && !ownerPolicy.blockedPackages().isEmpty()) {
                Set<String> mainVis = queryVisiblePackagesOnDisplay(0);
                if (mainVis == null || ownerPolicy.blocksAny(mainVis)) {
                    return errWithCode("ui.paste_text", "BLOCKED_APP_VISIBLE",
                            "Clipboard key paste denied while owner-blocked or unknown app is visible on Display 0. "
                                    + MobileCommandHints.blockedPackageHint(""));
                }
            }
            boolean deviceLocked = isDeviceLockedSafe(shellCtx);
            if (deviceLocked) {
                return errWithCode("ui.paste_text", "DEVICE_LOCKED", CLIPBOARD_ACCESS_REFUSED_REASON);
            }
            boolean canRead = canReadClipboardOp(shellCtx);
            if (preserveClipboard && !canSafelyOverwriteClipboard(deviceLocked, canRead, false, true)) {
                return errWithCode("ui.paste_text", "CLIPBOARD_PRESERVE_UNAVAILABLE", CLIPBOARD_ACCESS_REFUSED_REASON);
            }
            ClipboardManager cm = (ClipboardManager) shellCtx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) {
                return errWithCode("ui.paste_text", "CLIPBOARD_UNAVAILABLE", "ClipboardManager unavailable");
            }
            boolean hadPrev = false;
            boolean readOk = false;
            ClipData prev = null;
            if (preserveClipboard) {
                try {
                    hadPrev = cm.hasPrimaryClip();
                    prev = hadPrev ? cm.getPrimaryClip() : null;
                    readOk = !hadPrev || prev != null;
                } catch (Throwable ignored) {
                    return errWithCode("ui.paste_text", "CLIPBOARD_PRESERVE_UNAVAILABLE",
                            "Existing clipboard unreadable; refusing destructive paste");
                }
                if (!canSafelyOverwriteClipboard(deviceLocked, canRead, hadPrev, readOk)) {
                    return errWithCode("ui.paste_text", "CLIPBOARD_PRESERVE_UNAVAILABLE",
                            "Existing clipboard unreadable; refusing destructive paste");
                }
            }
            boolean attemptedWrite = false;
            try {
                ClipData clip = ClipData.newPlainText("chaos_paste", text);
                if (isSensitive && Build.VERSION.SDK_INT >= 33) {
                    PersistableBundle extras = new PersistableBundle();
                    extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                    clip.getDescription().setExtras(extras);
                }
                attemptedWrite = true;
                cm.setPrimaryClip(clip);
                if (selectAllFirst) {
                    if (!injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_A,
                            KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON)) {
                        return errWithCode("ui.paste_text", "KEY_INJECT_FAILED",
                                "Failed to dispatch Ctrl+A select-all before paste on display " + displayId);
                    }
                    Thread.sleep(80L);
                }
                if (!injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_PASTE, 0)) {
                    return errWithCode("ui.paste_text", "KEY_INJECT_FAILED",
                            "Failed to dispatch KEYCODE_PASTE on display " + displayId);
                }
                Thread.sleep(220L);
                // Without an accessible target node to read back DOM text, stay honest: UNKNOWN_NO_RETRY.
                return new JSONObject()
                        .put("ok", true)
                        .put("typed", true)
                        .put("committed", false)
                        .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                        .put("verified", JSONObject.NULL)
                        .put("stage", "paste")
                        .put("method", "clipboard_key_paste")
                        .put("select_all", selectAllFirst)
                        .put("bytes", utf8.length)
                        .put("chars", text.length())
                        .put("sha256", sha256Hex)
                        .put("display_id", displayId);
            } catch (Throwable t) {
                return errWithCode("ui.paste_text", "CLIPBOARD_PASTE_FAILED",
                        "Clipboard key paste failed: " + t.getClass().getSimpleName());
            } finally {
                if (attemptedWrite && preserveClipboard && readOk) {
                    if (hadPrev && prev != null) {
                        try {
                            cm.setPrimaryClip(prev);
                        } catch (Throwable restoreErr) {
                            try {
                                cm.clearPrimaryClip();
                            } catch (Throwable ignored) {
                            }
                        }
                    } else if (!hadPrev) {
                        try {
                            cm.clearPrimaryClip();
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        }
    }

    private JSONObject selectAllAndDeleteAndType(
            int displayId,
            String text,
            boolean submit,
            OwnerPolicy ownerPolicy,
            String cmd
    ) throws Exception {
        if (ownerPolicy != null && !ownerPolicy.blockedPackages().isEmpty()) {
            Set<String> targetVis = queryVisiblePackagesOnDisplay(displayId);
            if (targetVis == null || targetVis.isEmpty() || ownerPolicy.blocksAny(targetVis)) {
                return errWithCode(cmd, "BLOCKED_APP_VISIBLE",
                        "select_all_and_delete denied while owner-blocked or unknown app is visible on display "
                                + displayId + ". " + MobileCommandHints.blockedPackageHint(""));
            }
            if (displayId != 0) {
                Set<String> mainVis = queryVisiblePackagesOnDisplay(0);
                if (mainVis == null || mainVis.isEmpty() || ownerPolicy.blocksAny(mainVis)) {
                    return errWithCode(cmd, "BLOCKED_APP_VISIBLE",
                            "select_all_and_delete denied while owner-blocked or unknown app is visible on Display 0. "
                                    + MobileCommandHints.blockedPackageHint(""));
                }
            }
        }
        if (isDeviceLockedSafe(shellCtx)) {
            return errWithCode(cmd, "DEVICE_LOCKED",
                    "select_all_and_delete denied while device is locked.");
        }
        if (!injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_A,
                KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON)) {
            return errWithCode(cmd, "KEY_INJECT_FAILED",
                    "Failed to dispatch Ctrl+A select-all on display " + displayId);
        }
        try {
            Thread.sleep(80L);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return new JSONObject()
                    .put("ok", false)
                    .put("typed", false)
                    .put("committed", true)
                    .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                    .put("error_code", "INTERRUPTED")
                    .put("verified", JSONObject.NULL)
                    .put("stage", TextInsertPolicy.STAGE_INSERT)
                    .put("method", "select_all_and_delete")
                    .put("select_all", true)
                    .put("cleared_with_del", false)
                    .put("display_id", displayId)
                    .put("reason", "Interrupted after Ctrl+A before KEYCODE_DEL; do not blindly retry.");
        }
        boolean delOk;
        try {
            delOk = injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_DEL, 0);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return new JSONObject()
                    .put("ok", false)
                    .put("typed", false)
                    .put("committed", true)
                    .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                    .put("error_code", "INTERRUPTED")
                    .put("verified", JSONObject.NULL)
                    .put("stage", TextInsertPolicy.STAGE_INSERT)
                    .put("method", "select_all_and_delete")
                    .put("select_all", true)
                    .put("cleared_with_del", false)
                    .put("display_id", displayId)
                    .put("reason", "Interrupted during KEYCODE_DEL after Ctrl+A; do not blindly retry.");
        }
        if (!delOk) {
            return new JSONObject()
                    .put("ok", false)
                    .put("typed", false)
                    .put("committed", true)
                    .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                    .put("error_code", "KEY_INJECT_FAILED")
                    .put("verified", JSONObject.NULL)
                    .put("stage", TextInsertPolicy.STAGE_INSERT)
                    .put("method", "select_all_and_delete")
                    .put("select_all", true)
                    .put("cleared_with_del", false)
                    .put("display_id", displayId)
                    .put("reason", "Failed to dispatch KEYCODE_DEL after Ctrl+A on display "
                            + displayId + "; selection may have changed, do not blindly retry.");
        }
        if (!text.isEmpty()) {
            try {
                Thread.sleep(60L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return new JSONObject()
                        .put("ok", false)
                        .put("typed", false)
                        .put("committed", true)
                        .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                        .put("error_code", "INTERRUPTED")
                        .put("verified", JSONObject.NULL)
                        .put("stage", TextInsertPolicy.STAGE_INSERT)
                        .put("method", "select_all_and_delete")
                        .put("select_all", true)
                        .put("cleared_with_del", true)
                        .put("display_id", displayId)
                        .put("reason", "Interrupted after Ctrl+A + DEL before input text; do not blindly retry.");
            }
            ProcResult pr;
            try {
                pr = execProcessResult(Arrays.asList(
                        "/system/bin/input", "-d", String.valueOf(displayId), "text", text), 6_000L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return new JSONObject()
                        .put("ok", false)
                        .put("typed", false)
                        .put("committed", true)
                        .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                        .put("error_code", "INTERRUPTED")
                        .put("verified", JSONObject.NULL)
                        .put("stage", TextInsertPolicy.STAGE_INSERT)
                        .put("method", "select_all_and_delete")
                        .put("select_all", true)
                        .put("cleared_with_del", true)
                        .put("display_id", displayId)
                        .put("reason", "Interrupted during input text after Ctrl+A + DEL; do not blindly retry.");
            }
            if (pr.timedOut || pr.exitCode != 0) {
                return new JSONObject()
                        .put("ok", false)
                        .put("typed", false)
                        .put("committed", true)
                        .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                        .put("verified", JSONObject.NULL)
                        .put("stage", TextInsertPolicy.STAGE_INSERT)
                        .put("method", "select_all_and_delete")
                        .put("select_all", true)
                        .put("cleared_with_del", true)
                        .put("display_id", displayId)
                        .put("reason", "Cleared active WebView input via Ctrl+A + DEL, but input text failed; do not blindly retry.");
            }
        }
        JSONObject out = new JSONObject()
                .put("ok", true)
                .put("typed", !text.isEmpty())
                .put("committed", true)
                .put("outcome", ChaosEnvelopeVerifier.UNKNOWN_NO_RETRY)
                .put("verified", JSONObject.NULL)
                .put("stage", TextInsertPolicy.STAGE_INSERT)
                .put("method", "select_all_and_delete")
                .put("select_all", true)
                .put("cleared_with_del", true)
                .put("display_id", displayId);
        if (submit) {
            boolean enterOk;
            try {
                enterOk = injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_ENTER, 0);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return out.put("ok", false)
                        .put("stage", TextInsertPolicy.STAGE_ENTER)
                        .put("submitted", false)
                        .put("error_code", "INTERRUPTED")
                        .put("reason", "Interrupted during KEYCODE_ENTER submit after select_all_and_delete; do not blindly retry.");
            }
            out.put("stage", TextInsertPolicy.STAGE_ENTER).put("submitted", enterOk);
            if (!enterOk) {
                out.put("ok", false)
                        .put("error_code", "KEY_INJECT_FAILED")
                        .put("reason", "Cleared/typed WebView input via select_all_and_delete, but KEYCODE_ENTER submit failed on display "
                                + displayId + "; do not blindly retry.");
            }
        }
        return out;
    }

    static boolean hasInputMethodWindow(List<AccessibilityWindowInfo> windows) {
        if (windows == null) {
            return false;
        }
        Rect bounds = new Rect();
        for (AccessibilityWindowInfo w : windows) {
            if (w != null && w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                bounds.setEmpty();
                w.getBoundsInScreen(bounds);
                if (!bounds.isEmpty()) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean isWebViewNode(AccessibilityNodeInfo n) {
        CharSequence cls = n == null ? null : n.getClassName();
        return cls != null && cls.toString().contains("WebView");
    }

    private static boolean isInsideWebViewSubtree(AccessibilityNodeInfo node) {
        AccessibilityNodeInfo cur = node;
        for (int depth = 0; cur != null && depth <= MAX_TREE_DEPTH; depth++) {
            if (isWebViewNode(cur)) {
                return true;
            }
            cur = cur.getParent();
        }
        return false;
    }

    static boolean hasFocusedInputInWebView(List<AccessibilityWindowInfo> windows) {
        return findFocusedInputInWebView(windows) != null;
    }

    private static AccessibilityNodeInfo findFocusedInputInWebView(List<AccessibilityWindowInfo> windows) {
        if (windows == null) {
            return null;
        }
        for (AccessibilityWindowInfo w : windows) {
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue;
            }
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) {
                continue;
            }
            AccessibilityNodeInfo f = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (f != null && isInsideWebViewSubtree(f)) {
                return f;
            }
        }
        return null;
    }

    private static boolean isPasswordInputType(int inputType) {
        int cls = inputType & InputType.TYPE_MASK_CLASS;
        int variation = inputType & InputType.TYPE_MASK_VARIATION;
        if (cls == InputType.TYPE_CLASS_TEXT) {
            return variation == InputType.TYPE_TEXT_VARIATION_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                    || variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD;
        }
        if (cls == InputType.TYPE_CLASS_NUMBER) {
            return variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD;
        }
        return false;
    }

    private static boolean isNodeSensitive(AccessibilityNodeInfo node) {
        if (node == null) {
            return false;
        }
        try {
            if (node.isPassword()) {
                return true;
            }
            if (isPasswordInputType(node.getInputType())) {
                return true;
            }
            CharSequence hintCs = node.getHintText();
            if (hintCs != null && TextInsertPolicy.hintLooksSensitive(hintCs.toString())) {
                return true;
            }
            CharSequence descCs = node.getContentDescription();
            if (descCs != null && TextInsertPolicy.hintLooksSensitive(descCs.toString())) {
                return true;
            }
            String rid = node.getViewIdResourceName();
            if (rid != null && TextInsertPolicy.hintLooksSensitive(rid)) {
                return true;
            }
        } catch (Throwable ignored) {
            // Fail closed on binder/runtime errors when inspecting potential password nodes.
            return true;
        }
        return false;
    }

    static boolean isFocusedInputSensitive(List<AccessibilityWindowInfo> windows) {
        if (windows == null) {
            return false;
        }
        for (AccessibilityWindowInfo w : windows) {
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue;
            }
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) {
                continue;
            }
            AccessibilityNodeInfo f = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (f != null && isNodeSensitive(f)) {
                return true;
            }
        }
        return false;
    }

    static boolean hasAnySensitiveNodeInWebView(List<AccessibilityWindowInfo> windows) {
        if (windows == null) {
            return false;
        }
        int[] visited = {0};
        for (AccessibilityWindowInfo w : windows) {
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue;
            }
            AccessibilityNodeInfo root = w.getRoot();
            if (containsSensitiveNodeInWebView(root, false, 0, visited, new int[]{0})) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsSensitiveNodeInWebView(
            AccessibilityNodeInfo n,
            boolean insideWebView,
            int depth,
            int[] visited,
            int[] wvVisited
    ) {
        if (n == null) {
            return false;
        }
        if (insideWebView) {
            // Fail closed if WebView subtree scan truncates on depth or node cap.
            if (depth > MAX_TREE_DEPTH || wvVisited[0]++ >= MAX_TREE_SCAN) {
                return true;
            }
        } else {
            // Fail closed if outer scan truncates before verifying no WebView contains passwords.
            if (depth > MAX_TREE_DEPTH || visited[0]++ >= MAX_TREE_SCAN) {
                return true;
            }
        }
        boolean enteringWv = !insideWebView && isWebViewNode(n);
        boolean inWv = insideWebView || enteringWv;
        int[] childWvVisited = enteringWv ? new int[]{0} : wvVisited;
        if (inWv && isNodeSensitive(n)) {
            return true;
        }
        int count = n.getChildCount();
        for (int i = 0; i < count; i++) {
            if (containsSensitiveNodeInWebView(n.getChild(i), inWv, depth + 1, visited, childWvVisited)) {
                return true;
            }
        }
        return false;
    }

    static boolean hasWebViewContext(List<AccessibilityWindowInfo> windows) {
        if (windows == null) {
            return false;
        }
        int[] visited = {0};
        for (AccessibilityWindowInfo w : windows) {
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue;
            }
            AccessibilityNodeInfo root = w.getRoot();
            if (containsWebViewNode(root, 0, visited)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsWebViewNode(AccessibilityNodeInfo n, int depth, int[] visited) {
        if (n == null || depth > MAX_TREE_DEPTH || visited[0]++ >= MAX_TREE_SCAN) {
            return false;
        }
        CharSequence cls = n.getClassName();
        if (cls != null && cls.toString().contains("WebView")) {
            return true;
        }
        int count = n.getChildCount();
        for (int i = 0; i < count; i++) {
            if (containsWebViewNode(n.getChild(i), depth + 1, visited)) {
                return true;
            }
        }
        return false;
    }

    private static AccessibilityNodeInfo findFocusedEditableExpanded(List<AccessibilityWindowInfo> windows) {
        if (windows == null) {
            return null;
        }
        for (AccessibilityWindowInfo w : windows) {
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue;
            }
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) {
                continue;
            }
            AccessibilityNodeInfo f = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (isEditableNode(f)) {
                return f;
            }
            AccessibilityNodeInfo walked = walkEditableNode(root, 0, new int[]{0});
            if (walked != null) {
                return walked;
            }
        }
        return null;
    }

    private static AccessibilityNodeInfo walkEditableNode(
            AccessibilityNodeInfo n, int depth, int[] visited) {
        if (n == null || depth > MAX_TREE_DEPTH || visited[0]++ >= MAX_TREE_SCAN) {
            return null;
        }
        if (isEditableNode(n) && (n.isFocused() || n.isAccessibilityFocused())) {
            return n;
        }
        int count = n.getChildCount();
        for (int i = 0; i < count; i++) {
            AccessibilityNodeInfo child = n.getChild(i);
            AccessibilityNodeInfo hit = walkEditableNode(child, depth + 1, visited);
            if (hit != null) {
                return hit;
            }
        }
        return null;
    }

    static boolean canSafelyOverwriteClipboard(
            boolean deviceLocked,
            boolean canReadClipboard,
            boolean hasPrimaryClip,
            boolean primaryClipReadSucceeded
    ) {
        if (deviceLocked || !canReadClipboard) {
            return false;
        }
        return !hasPrimaryClip || primaryClipReadSucceeded;
    }

    static boolean isForbiddenDeeplinkScheme(String rawUri) {
        if (rawUri == null) {
            return false;
        }
        int idx = 0;
        int len = rawUri.length();
        while (idx < len) {
            int cp = rawUri.codePointAt(idx);
            boolean skip = cp == 0x034F
                    || cp == 0x180E
                    || Character.isISOControl(cp)
                    || Character.getType(cp) == Character.FORMAT
                    || Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp);
            if (!skip) {
                break;
            }
            idx += Character.charCount(cp);
        }
        String tail = rawUri.substring(idx);
        int colon = tail.indexOf(':');
        if (colon <= 0) {
            return false;
        }
        StringBuilder scheme = new StringBuilder(colon);
        for (int i = 0; i < colon; i++) {
            int cp = tail.codePointAt(i);
            boolean skip = cp == 0x034F
                    || cp == 0x180E
                    || Character.isISOControl(cp)
                    || Character.getType(cp) == Character.FORMAT
                    || Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp);
            if (!skip) {
                scheme.appendCodePoint(cp);
            }
            if (Character.isSupplementaryCodePoint(cp)) {
                i++;
            }
        }
        String norm = scheme.toString().toLowerCase(Locale.ROOT);
        return "intent".equals(norm) || "android-app".equals(norm);
    }

    static boolean isDeviceLockedSafe(Context ctx) {
        if (ctx == null) {
            return true;
        }
        try {
            KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);
            return km == null || km.isDeviceLocked();
        } catch (Throwable ignored) {
            return true;
        }
    }

    // Keep unsafeCheckOpNoThrow (deprecated in API 37) to avoid API 29-35 deprecation warnings on checkOpNoThrow.
    @SuppressWarnings("deprecation")
    private static int checkClipboardOpNoThrow(AppOpsManager aom, String opPkg) {
        return aom.unsafeCheckOpNoThrow(OPSTR_READ_CLIPBOARD, android.os.Process.myUid(), opPkg);
    }

    static boolean canReadClipboardOp(Context ctx) {
        if (ctx == null) {
            return false;
        }
        try {
            AppOpsManager aom = (AppOpsManager) ctx.getSystemService(Context.APP_OPS_SERVICE);
            if (aom == null) {
                return false;
            }
            String opPkg = ctx.getOpPackageName();
            if (opPkg == null || opPkg.trim().isEmpty()) {
                opPkg = ctx.getPackageName();
            }
            if (opPkg == null || opPkg.trim().isEmpty()) {
                return false;
            }
            if (checkClipboardOpNoThrow(aom, opPkg) != AppOpsManager.MODE_ALLOWED) {
                return false;
            }
            if (ctx.checkSelfPermission(PERM_READ_CLIPBOARD_BG) == PackageManager.PERMISSION_GRANTED) {
                return true;
            }
            String defaultIme = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.DEFAULT_INPUT_METHOD);
            return defaultIme != null && defaultIme.startsWith(opPkg + "/");
        } catch (Throwable ignored) {
            return false;
        }
    }

    private PasteResult pasteViaClipboard(
            AccessibilityNodeInfo target,
            String text,
            boolean isSensitive,
            boolean suppressVerify,
            boolean clearFirst
    ) {
        synchronized (CLIPBOARD_LOCK) {
            if (shellCtx == null) {
                return new PasteResult(false, "Shell context unavailable");
            }
            boolean deviceLocked = isDeviceLockedSafe(shellCtx);
            boolean canRead = canReadClipboardOp(shellCtx);
            if (!canSafelyOverwriteClipboard(deviceLocked, canRead, false, true)) {
                return new PasteResult(false, CLIPBOARD_ACCESS_REFUSED_REASON);
            }
            ClipboardManager cm = (ClipboardManager) shellCtx.getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) {
                return new PasteResult(false, "ClipboardManager unavailable");
            }
            final boolean hadPrev;
            final ClipData prev;
            final boolean readOk;
            try {
                hadPrev = cm.hasPrimaryClip();
                prev = hadPrev ? cm.getPrimaryClip() : null;
                readOk = !hadPrev || prev != null;
            } catch (Throwable ignored) {
                return new PasteResult(false, "Existing clipboard unreadable; refusing destructive paste");
            }
            if (!canSafelyOverwriteClipboard(deviceLocked, canRead, hadPrev, readOk)) {
                return new PasteResult(false, "Existing clipboard unreadable; refusing destructive paste");
            }
            boolean attemptedWrite = false;
            try {
                ClipData clip = ClipData.newPlainText("chaos_paste", text);
                if (isSensitive && Build.VERSION.SDK_INT >= 33) {
                    PersistableBundle extras = new PersistableBundle();
                    extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
                    clip.getDescription().setExtras(extras);
                }
                attemptedWrite = true;
                cm.setPrimaryClip(clip);
                String failReason = performSelectAllPaste(target, text, suppressVerify, clearFirst);
                return failReason.isEmpty() ? new PasteResult(true, "") : new PasteResult(false, failReason);
            } catch (Throwable t) {
                return new PasteResult(false, "Clipboard paste failed: " + t.getClass().getSimpleName());
            } finally {
                if (attemptedWrite) {
                    if (hadPrev && prev != null) {
                        try {
                            cm.setPrimaryClip(prev);
                        } catch (Throwable restoreErr) {
                            try {
                                cm.clearPrimaryClip();
                            } catch (Throwable ignored) {
                            }
                        }
                    } else if (!hadPrev) {
                        try {
                            cm.clearPrimaryClip();
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
        }
    }

    static String performSelectAllPaste(
            AccessibilityNodeInfo target,
            String text,
            boolean suppressVerify,
            boolean clearFirst
    ) {
        CharSequence cur = target.getText();
        boolean showingHint = target.isShowingHintText();
        String curStr = (cur == null || showingHint) ? "" : cur.toString();
        int curLen = curStr.length();
        int origSelStart = target.getTextSelectionStart();
        int origSelEnd = target.getTextSelectionEnd();
        boolean selectedAll = false;
        if (clearFirst && curLen > 0) {
            Bundle selAll = new Bundle();
            selAll.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, 0);
            selAll.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, curLen);
            selectedAll = target.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, selAll);
            if (!selectedAll) {
                return "ACTION_SET_SELECTION rejected; refusing destructive clear before paste";
            }
        }
        String prePaste = suppressVerify ? null : curStr;
        boolean pasted = target.performAction(AccessibilityNodeInfo.ACTION_PASTE);
        if (!pasted) {
            if (selectedAll && origSelStart >= 0 && origSelEnd >= 0
                    && origSelStart <= curLen && origSelEnd <= curLen) {
                Bundle restoreSel = new Bundle();
                restoreSel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, origSelStart);
                restoreSel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, origSelEnd);
                target.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, restoreSel);
            }
            return "ACTION_PASTE rejected";
        }
        waitForPasteConsumption(target, text, prePaste, suppressVerify);
        return "";
    }

    private static void waitForPasteConsumption(
            AccessibilityNodeInfo target,
            String text,
            String prePaste,
            boolean suppressVerify
    ) {
        long start = System.currentTimeMillis();
        long minSettleMs = start + 180L;
        long deadlineMs = start + 500L;
        boolean alreadyContained = prePaste != null && prePaste.contains(text);
        while (true) {
            try {
                Thread.sleep(60L);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            }
            long now = System.currentTimeMillis();
            if (!suppressVerify && (!alreadyContained || now >= minSettleMs) && target.refresh()) {
                CharSequence cur = target.getText();
                if (cur != null && cur.toString().contains(text)) {
                    break;
                }
            }
            if (now >= deadlineMs || (suppressVerify && now >= minSettleMs)) {
                break;
            }
        }
    }

    private boolean performImeEnterOrFallback(int displayId, AccessibilityNodeInfo target) {
        try {
            if (target != null && target.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.getId())) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        try {
            execProcess(Arrays.asList(
                    "/system/bin/input", "-d", String.valueOf(displayId), "keyevent", "66"), 6_000L);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isSafeAsciiImeText(String text) {
        return TextInsertPolicy.isSafeAsciiImeText(text);
    }

    private JSONObject attachPostStateIfRequested(
            JSONObject resp,
            JSONObject req,
            int displayId,
            OwnerPolicy ownerPolicy
    ) {
        if (req == null || !req.optBoolean("include_post_state", false)) {
            return resp;
        }
        try {
            OwnerPolicy effectivePolicy = ownerPolicy == null ? extractOwnerPolicy(req) : ownerPolicy;
            Set<String> excludedPkgs = effectivePolicy.effectiveExcludedPackages(extractExcludedPackages(req));
            if (!effectivePolicy.blockedPackages().isEmpty()) {
                Set<String> visiblePkgs = queryVisiblePackagesOnDisplay(displayId);
                if (visiblePkgs == null || visiblePkgs.isEmpty()) {
                    resp.put("post_state_error", "UNKNOWN_VISIBLE_PACKAGES");
                    return resp;
                }
                if (effectivePolicy.blocksAny(visiblePkgs)) {
                    resp.put("post_state_error", "BLOCKED_APP_VISIBLE");
                    return resp;
                }
            }
            String coordSpace = parseCoordSpaceOrThrow(req);
            JSONObject rawPost = buildCompactTree(displayId, Math.max(10, Math.min(120, req.optInt("max_nodes", 60))), null, coordSpace);
            JSONObject postTree = new JSONObject(ShaftMcpMobileAdapter.redactSensitiveNodes(rawPost.toString()));
            List<Map<String, Object>> nodes = jsonArrayToNodeMaps(postTree.optJSONArray("nodes"));
            if (!effectivePolicy.blockedPackages().isEmpty()) {
                Set<String> nodePkgs = new LinkedHashSet<>();
                boolean sawBlankPkg = false;
                for (Map<String, Object> n : nodes) {
                    String np = ShaftMcpMobileAdapter.normalizePackageToken(nodeStr(n, "package"));
                    if (np.isEmpty()) {
                        sawBlankPkg = true;
                        nodePkgs.add("");
                    } else {
                        nodePkgs.add(np);
                    }
                }
                if (sawBlankPkg) {
                    resp.put("post_state_error", "UNKNOWN_VISIBLE_PACKAGES");
                    return resp;
                }
                if (!nodePkgs.isEmpty() && effectivePolicy.blocksAny(nodePkgs)) {
                    resp.put("post_state_error", "BLOCKED_APP_VISIBLE");
                    return resp;
                }
            }
            if (!excludedPkgs.isEmpty()) {
                List<Map<String, Object>> masked = maskExcludedOrUnknownPackages(nodes, excludedPkgs);
                postTree.put("nodes", nodeMapsToJsonArray(masked));
                postTree.put("returned_nodes", masked.size());
            }
            resp.put("post_state", postTree);
        } catch (Throwable t) {
            try {
                resp.put("post_state_error", t.getMessage());
            } catch (Exception ignored) {
            }
        }
        return resp;
    }

    private static final class A11yClickResult {
        final boolean clicked;
        final String fallbackReason;

        A11yClickResult(boolean clicked, String fallbackReason) {
            this.clicked = clicked;
            this.fallbackReason = fallbackReason == null ? "" : fallbackReason;
        }
    }

    private JSONObject tryCtrlASelectAllFallback(
            int displayId,
            OwnerPolicy ownerPolicy,
            String text,
            boolean submit,
            String cmd
    ) {
        try {
            boolean safeAscii = text == null || text.isEmpty()
                    || (!TextInsertPolicy.containsSensitive(text) && isSafeAsciiImeText(text));
            if (safeAscii) {
                return selectAllAndDeleteAndType(displayId, text == null ? "" : text, submit, ownerPolicy, cmd);
            }
            boolean selected = injectKeyWithModifiers(
                    displayId, KeyEvent.KEYCODE_A, KeyEvent.META_CTRL_ON | KeyEvent.META_CTRL_LEFT_ON);
            if (!selected) {
                return errWithCode(cmd, "KEY_INJECT_FAILED",
                        "Deterministic Ctrl+A select-all fallback failed on display " + displayId);
            }
            return null;
        } catch (Throwable t) {
            Log.w(LOG_TAG, "tryCtrlASelectAllFallback failed on display " + displayId + ": "
                    + t.getClass().getSimpleName());
            return null;
        }
    }

    private A11yClickResult tryA11yClickWithAncestorDetailed(int displayId, int x, int y, int maxLevels) {
        try {
            A11yClickResult res = withDisplayWindows(displayId, windows -> {
                if (windows == null || windows.isEmpty()) {
                    return new A11yClickResult(false, "WINDOWS_UNAVAILABLE");
                }
                boolean sawClickable = false;
                String lastFailure = "";
                Rect scratch = new Rect();
                List<AccessibilityWindowInfo> orderedWindows = canonicalWindowRoots(windows);
                // canonicalWindowRoots sorts by layer ascending (background first, topmost last).
                for (int i = orderedWindows.size() - 1; i >= 0; i--) {
                    AccessibilityWindowInfo w = orderedWindows.get(i);
                    if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) continue;
                    AccessibilityNodeInfo root = w.getRoot();
                    if (root == null) continue;
                    AccessibilityNodeInfo hit = findDeepestNodeAt(root, x, y, scratch, 0, new int[]{0});
                    AccessibilityNodeInfo cur = hit;
                    for (int lvl = 0; lvl < maxLevels && cur != null; lvl++) {
                        try {
                            if (cur.isClickable() && cur.isEnabled()) {
                                sawClickable = true;
                                if (cur.performAction(AccessibilityNodeInfo.ACTION_CLICK)) {
                                    return new A11yClickResult(true, "");
                                }
                                lastFailure = "ACTION_CLICK_RETURNED_FALSE";
                            }
                            cur = cur.getParent();
                        } catch (Throwable nodeErr) {
                            lastFailure = ShaftMcpMobileAdapter.classifyA11yFallbackException(nodeErr);
                            Log.w(LOG_TAG, "tryA11yClickWithAncestorDetailed ancestor lvl=" + lvl
                                    + " err=" + lastFailure);
                            break;
                        }
                    }
                }
                if (sawClickable && (lastFailure.isEmpty() || "ACTION_CLICK_RETURNED_FALSE".equals(lastFailure))) {
                    return new A11yClickResult(false, "ACTION_CLICK_RETURNED_FALSE");
                }
                return new A11yClickResult(false,
                        lastFailure.isEmpty() ? "NO_CLICKABLE_NODE_AT_POINT" : lastFailure);
            });
            return res == null ? new A11yClickResult(false, "WINDOWS_UNAVAILABLE") : res;
        } catch (Throwable t) {
            String reason = ShaftMcpMobileAdapter.classifyA11yFallbackException(t);
            Log.w(LOG_TAG, "tryA11yClickWithAncestorDetailed failed on display " + displayId + ": " + reason);
            return new A11yClickResult(false, reason);
        }
    }

    private static AccessibilityNodeInfo findDeepestNodeAt(
            AccessibilityNodeInfo n, int x, int y, Rect scratch, int depth, int[] visited) {
        if (n == null || depth > MAX_TREE_DEPTH || visited[0]++ >= MAX_TREE_SCAN) return null;
        n.getBoundsInScreen(scratch);
        if (!scratch.contains(x, y)) return null;
        for (int i = n.getChildCount() - 1; i >= 0; i--) {
            AccessibilityNodeInfo hit = findDeepestNodeAt(n.getChild(i), x, y, scratch, depth + 1, visited);
            if (hit != null) return hit;
        }
        return n;
    }

    private OwnerPolicy extractOwnerPolicy(JSONObject req) {
        Set<String> ownerBlocked = new LinkedHashSet<>();
        if (req != null && req.has("owner_blocked_packages") && !req.isNull("owner_blocked_packages")) {
            JSONArray arr = req.optJSONArray("owner_blocked_packages");
            if (arr != null) {
                for (int i = 0; i < arr.length(); i++) {
                    String p = arr.optString(i, "").trim();
                    if (!p.isEmpty()) {
                        ownerBlocked.add(p);
                    }
                }
            }
        }
        boolean allowMain = req == null || req.optBoolean("owner_allow_main_display", true);
        return new OwnerPolicy(ownerBlocked, allowMain);
    }

    private static String policyCommandName(String cmd, JSONObject req) {
        return OwnerPolicy.resolvePolicyCommand(cmd, req == null ? "" : req.optString("keycode", ""));
    }

    private int resolveExistingOrDefaultDisplayId(JSONObject req) {
        String screen = req.optString("screen", "background").trim().toLowerCase(Locale.ROOT);
        String surface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
        if ("main".equals(screen) || "foreground".equals(surface) || req.optInt("display_id", -1) == 0) {
            return 0;
        }
        int explicit = req.optInt("display_id", -1);
        synchronized (screens) {
            if (explicit > 0 && screens.containsKey(explicit)) {
                return explicit;
            }
            if (primaryBgDisplayId != null && screens.containsKey(primaryBgDisplayId)) {
                return primaryBgDisplayId;
            }
            if (!screens.isEmpty()) {
                return screens.values().iterator().next().displayId;
            }
        }
        return 0;
    }

    private Set<String> queryVisiblePackagesOnDisplay(int displayId) {
        try {
            return withDisplayWindows(displayId, windows -> {
                Set<String> pkgs = new LinkedHashSet<>();
                if (windows != null) {
                    for (AccessibilityWindowInfo w : windows) {
                        if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) continue;
                        AccessibilityNodeInfo root = w.getRoot();
                        String p = (root != null && root.getPackageName() != null)
                                ? root.getPackageName().toString().trim()
                                : "";
                        if (p.isEmpty()) {
                            if (w.getType() == AccessibilityWindowInfo.TYPE_APPLICATION
                                    || (w.getType() == AccessibilityWindowInfo.TYPE_SYSTEM
                                    && (w.isActive() || w.isFocused()))) {
                                pkgs.add("");
                            }
                            continue;
                        }
                        pkgs.add(p);
                    }
                }
                return pkgs;
            });
        } catch (Throwable ignored) {
            return null;
        }
    }

    private Set<String> resolveIntentPackages(String uri, String explicitPkg) {
        if (shellCtx == null || isForbiddenDeeplinkScheme(uri)) {
            return null;
        }
        try {
            PackageManager pm = shellCtx.getPackageManager();
            if (pm == null) {
                return null;
            }
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(uri));
            if (explicitPkg != null && !explicitPkg.isEmpty()) {
                int slash = explicitPkg.indexOf('/');
                if (slash >= 0) {
                    intent.setPackage(explicitPkg.substring(0, slash));
                } else {
                    intent.setPackage(explicitPkg);
                }
            }
            List<ResolveInfo> list = pm.queryIntentActivities(intent, 0);
            Set<String> resolved = new LinkedHashSet<>();
            if (list != null) {
                for (ResolveInfo ri : list) {
                    if (ri != null && ri.activityInfo != null && ri.activityInfo.packageName != null) {
                        String p = ri.activityInfo.packageName.trim().toLowerCase(Locale.ROOT);
                        if (!p.isEmpty()) {
                            resolved.add(p);
                        }
                    }
                }
            }
            return resolved;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static UiAutomation createUiAutomation(Looper looper, Context ctx) throws Exception {
        Object conn = Class.forName("android.app.UiAutomationConnection").getDeclaredConstructor().newInstance();
        Class<?> iface = Class.forName("android.app.IUiAutomationConnection");
        try {
            Constructor<UiAutomation> c1 = UiAutomation.class.getDeclaredConstructor(Looper.class, iface);
            c1.setAccessible(true);
            return c1.newInstance(looper, conn);
        } catch (NoSuchMethodException ignored) {
            Constructor<UiAutomation> c2 = UiAutomation.class.getDeclaredConstructor(Context.class, iface);
            c2.setAccessible(true);
            return c2.newInstance(ctx, conn);
        }
    }

    // -------------------------------------------------------------------------
    // Off-Screen VirtualDisplay Wrapper
    // -------------------------------------------------------------------------

    private static final class VirtualScreen {
        final int displayId;
        final boolean trusted;
        final int dpi;
        private final VirtualDisplay vd;
        private final ImageReader reader;
        private final HandlerThread ht;
        private final ScheduledExecutorService awakeExec;
        private final Object powerBinder;
        private final Method userActivityMethod;

        private final Object frameLock = new Object();
        private Bitmap latestFrame;
        private int width;
        private int height;

        private VirtualScreen(VirtualDisplay vd, ImageReader reader, HandlerThread ht, boolean trusted, int w, int h, int dpi) {
            this.vd = vd;
            this.reader = reader;
            this.ht = ht;
            this.trusted = trusted;
            this.width = w;
            this.height = h;
            this.dpi = dpi;
            this.displayId = vd.getDisplay().getDisplayId();

            setLocalImePolicy(this.displayId);
            this.userActivityMethod = findPerDisplayUserActivity();
            this.powerBinder = this.userActivityMethod != null ? getPowerBinder() : null;
            this.reader.setOnImageAvailableListener(r -> copyFrame(), new Handler(ht.getLooper()));

            if (trusted && this.userActivityMethod != null) {
                this.awakeExec = Executors.newSingleThreadScheduledExecutor();
                this.awakeExec.scheduleWithFixedDelay(() -> {
                    if (shouldPulseKeepalive(queryDisplayGroup(displayId))) {
                        pulseUserActivity();
                    }
                }, 0L, 4_000L, TimeUnit.MILLISECONDS);
            } else {
                this.awakeExec = null;
            }
        }

        static VirtualScreen create(Context shellCtx, int w, int h, int dpi) throws Exception {
            Constructor<DisplayManager> ctor = DisplayManager.class.getDeclaredConstructor(Context.class);
            ctor.setAccessible(true);
            DisplayManager dm = ctor.newInstance(shellCtx);

            HandlerThread ht = new HandlerThread("chaoscontrol-vd");
            ht.start();
            ImageReader reader = ImageReader.newInstance(w, h, PixelFormat.RGBA_8888, 2);

            // #150: API 31-36 flag ladder; ADD_TRUSTED_DISPLAY SecurityException drops a rung.
            final String vdName = VirtualDisplayWatchdog.displayName("bg");
            VirtualDisplayFlagNegotiator.Result<VirtualDisplay> neg;
            try {
                neg = VirtualDisplayFlagNegotiator.negotiate(Build.VERSION.SDK_INT,
                        f -> dm.createVirtualDisplay(vdName, w, h, dpi, reader.getSurface(), f));
            } catch (RuntimeException e) {
                reader.close();
                ht.quitSafely();
                throw e;
            }
            return new VirtualScreen(neg.display, reader, ht, neg.trusted, w, h, dpi);
        }

        private static int flags(boolean trusted) {
            int f = VD_FLAG_PUBLIC | VD_FLAG_OWN_CONTENT_ONLY | VD_FLAG_SUPPORTS_TOUCH
                    | VD_FLAG_ROTATES_WITH_CONTENT | VD_FLAG_DESTROY_CONTENT_ON_REMOVAL;
            if (Build.VERSION.SDK_INT >= 33) {
                f |= VD_FLAG_TOUCH_FEEDBACK_DISABLED;
                if (trusted) {
                    f |= VD_FLAG_TRUSTED | VD_FLAG_OWN_DISPLAY_GROUP | VD_FLAG_ALWAYS_UNLOCKED;
                }
            }
            if (Build.VERSION.SDK_INT >= 34 && trusted) {
                f |= VD_FLAG_OWN_FOCUS | VD_FLAG_STEAL_TOP_FOCUS_DISABLED;
            }
            return f;
        }

        private void copyFrame() {
            try (Image img = reader.acquireLatestImage()) {
                if (img == null) return;
                Image.Plane p = img.getPlanes()[0];
                ByteBuffer buf = p.getBuffer();
                int rowPixels = p.getRowStride() / p.getPixelStride();
                synchronized (frameLock) {
                    if (latestFrame == null || latestFrame.getWidth() != rowPixels || latestFrame.getHeight() != img.getHeight()) {
                        latestFrame = Bitmap.createBitmap(rowPixels, img.getHeight(), Bitmap.Config.ARGB_8888);
                    }
                    latestFrame.copyPixelsFromBuffer(buf);
                    width = img.getWidth();
                    height = img.getHeight();
                }
            } catch (Throwable ignored) {
            }
        }

        JSONObject captureJpegJson(int maxShort, int maxLong, int quality) throws Exception {
            Bitmap snap;
            int rw, rh;
            int attempts = 0;
            while (true) {
                synchronized (frameLock) {
                    if (latestFrame != null) {
                        rw = width;
                        rh = height;
                        snap = Bitmap.createBitmap(latestFrame, 0, 0, rw, rh);
                        break;
                    }
                }
                int group = queryDisplayGroup(displayId);
                int mainState = queryDisplayState(0);
                if (checkDisplayGroup0Awake(group, mainState) != null) {
                    throw new DisplayGroup0AsleepException(displayId, mainState);
                }
                if (attempts >= SCREENSHOT_WAIT_ATTEMPTS) {
                    throw new NoFrameRenderedException(displayId);
                }
                attempts++;
                try {
                    Thread.sleep(SCREENSHOT_WAIT_POLL_MS);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted while waiting for frame on background display " + displayId, ie);
                }
            }
            double scale = Math.min(1.0, Math.min(
                    (double) maxShort / Math.min(rw, rh),
                    (double) maxLong / Math.max(rw, rh)));
            int ow = Math.max(1, (int) Math.round(rw * scale));
            int oh = Math.max(1, (int) Math.round(rh * scale));
            int[] sample = new int[32 * 32];
            for (int sy = 0; sy < 32; sy++) {
                for (int sx = 0; sx < 32; sx++) {
                    sample[sy * 32 + sx] = snap.getPixel(Math.min(rw - 1, sx * rw / 32), Math.min(rh - 1, sy * rh / 32));
                }
            }
            String frameStatus = VirtualDisplayFlagNegotiator.classifyFrame(sample, 32, 32);
            Bitmap scaled = scale < 1.0 ? Bitmap.createScaledBitmap(snap, ow, oh, true) : snap;
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            scaled.compress(Bitmap.CompressFormat.JPEG, quality, bos);
            return new JSONObject()
                    .put("display_id", displayId)
                    .put("width", ow)
                    .put("height", oh)
                    .put("raw_width", rw)
                    .put("raw_height", rh)
                    .put("frame_status", frameStatus)
                    .put("jpeg_base64", Base64.encodeToString(bos.toByteArray(), Base64.NO_WRAP));
        }

        void pulseUserActivity() {
            if (userActivityMethod == null || powerBinder == null) return;
            try {
                userActivityMethod.invoke(powerBinder, displayId, SystemClock.uptimeMillis(), USER_ACTIVITY_EVENT_TOUCH, 0);
            } catch (Throwable ignored) {
            }
        }

        JSONObject toStatusJson() throws Exception {
            return new JSONObject()
                    .put("display_id", displayId)
                    .put("trusted", trusted)
                    .put("display_group", queryDisplayGroup(displayId))
                    .put("width", width)
                    .put("height", height)
                    .put("dpi", dpi);
        }

        void close() {
            if (awakeExec != null) awakeExec.shutdownNow();
            restoreImePolicy(displayId);
            vd.release();
            reader.close();
            ht.quitSafely();
        }
    }

    // -------------------------------------------------------------------------
    // Shell Context & Direct Binder Utilities (Android 12-16+)
    // -------------------------------------------------------------------------

    private static Context buildShellContext() throws Exception {
        Class<?> atClass = Class.forName("android.app.ActivityThread");
        Object thread = atClass.getMethod("currentActivityThread").invoke(null);
        if (thread == null) {
            Constructor<?> ctor = atClass.getDeclaredConstructor();
            ctor.setAccessible(true);
            thread = ctor.newInstance();
            setField(atClass, "sCurrentActivityThread", null, thread);
            setField(atClass, "mSystemThread", thread, Boolean.TRUE);
            if (Build.VERSION.SDK_INT >= 31) {
                Class<?> cc = Class.forName("android.app.ConfigurationController");
                Class<?> ati = Class.forName("android.app.ActivityThreadInternal");
                Constructor<?> ccCtor = cc.getDeclaredConstructor(ati);
                ccCtor.setAccessible(true);
                setField(atClass, "mConfigurationController", thread, ccCtor.newInstance(thread));
            }
            Class<?> bd = Class.forName("android.app.ActivityThread$AppBindData");
            Constructor<?> bdCtor = bd.getDeclaredConstructor();
            bdCtor.setAccessible(true);
            Object bindData = bdCtor.newInstance();
            ApplicationInfo ai = new ApplicationInfo();
            ai.packageName = "com.android.shell";
            setField(bd, "appInfo", bindData, ai);
            setField(atClass, "mBoundApplication", thread, bindData);
        }
        Method getSys = atClass.getDeclaredMethod("getSystemContext");
        getSys.setAccessible(true);
        Context sys = (Context) getSys.invoke(thread);
        return new ContextWrapper(sys) {
            @Override public String getPackageName() { return "com.android.shell"; }
            @Override public String getOpPackageName() { return "com.android.shell"; }
            @Override public AttributionSource getAttributionSource() {
                return new AttributionSource.Builder(2000).setPackageName("com.android.shell").build();
            }
            @Override public Context getApplicationContext() { return this; }
        };
    }

    private static void setField(Class<?> cls, String name, Object target, Object val) throws Exception {
        Field f = cls.getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, val);
    }

    private static void restoreImePolicy(int displayId) {
        try {
            IBinder b = (IBinder) Class.forName("android.os.ServiceManager")
                    .getMethod("getService", String.class).invoke(null, "window");
            Object wm = Class.forName("android.view.IWindowManager$Stub")
                    .getMethod("asInterface", IBinder.class).invoke(null, b);
            wm.getClass().getMethod("setDisplayImePolicy", int.class, int.class)
                    .invoke(wm, displayId, DISPLAY_IME_POLICY_FALLBACK_DISPLAY);
        } catch (Throwable ignored) {
        }
    }

    private static void setLocalImePolicy(int displayId) {
        try {
            IBinder b = (IBinder) Class.forName("android.os.ServiceManager")
                    .getMethod("getService", String.class).invoke(null, "window");
            Object wm = Class.forName("android.view.IWindowManager$Stub")
                    .getMethod("asInterface", IBinder.class).invoke(null, b);
            wm.getClass().getMethod("setDisplayImePolicy", int.class, int.class)
                    .invoke(wm, displayId, DISPLAY_IME_POLICY_LOCAL);
        } catch (Throwable ignored) {
        }
    }

    private static Object getPowerBinder() {
        try {
            IBinder b = (IBinder) Class.forName("android.os.ServiceManager")
                    .getMethod("getService", String.class).invoke(null, "power");
            return Class.forName("android.os.IPowerManager$Stub")
                    .getMethod("asInterface", IBinder.class).invoke(null, b);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Method findPerDisplayUserActivity() {
        try {
            Class<?> pm = Class.forName("android.os.IPowerManager");
            Class<?>[] sig = {int.class, long.class, int.class, int.class};
            for (Method m : pm.getMethods()) {
                if ("userActivity".equals(m.getName()) && Arrays.equals(m.getParameterTypes(), sig)) {
                    return m;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String parseCoordSpaceOrThrow(JSONObject req) {
        if (!req.has("coord_space") || req.isNull("coord_space")) {
            return "px";
        }
        Object raw = req.opt("coord_space");
        if (!(raw instanceof String)) {
            throw new IllegalArgumentException("coord_space must be a string");
        }
        return AndroidTreeCompact.normalizeCoordSpace((String) raw);
    }

    static String validateDragDistancePx(int x1, int y1, int x2, int y2, long durationMs) {
        Map<String, Object> pxStep = new LinkedHashMap<>();
        pxStep.put("x1", x1);
        pxStep.put("y1", y1);
        pxStep.put("x2", x2);
        pxStep.put("y2", y2);
        pxStep.put("duration_ms", durationMs);
        return SwipeValidator.validateReadOnlySwipe(pxStep, "ui.drag");
    }

    static int resolveCoordPx(Object rawVal, String coordSpace, int dim, int dpi, String fieldName) {
        return AndroidTreeCompact.resolveCoordPx(rawVal, coordSpace, dim, dpi, fieldName);
    }

    private static int[] queryDisplayMetrics(int displayId) {
        try {
            Object dmg = Class.forName("android.hardware.display.DisplayManagerGlobal")
                    .getMethod("getInstance").invoke(null);
            Object info = dmg.getClass().getMethod("getDisplayInfo", int.class).invoke(dmg, displayId);
            if (info != null) {
                int w = info.getClass().getField("logicalWidth").getInt(info);
                int h = info.getClass().getField("logicalHeight").getInt(info);
                int dpi = info.getClass().getField("logicalDensityDpi").getInt(info);
                return new int[]{w, h, dpi};
            }
        } catch (Throwable ignored) {
        }
        return new int[]{1080, 2340, 450};
    }

    private static int queryDisplayGroup(int displayId) {
        try {
            Object dmg = Class.forName("android.hardware.display.DisplayManagerGlobal")
                    .getMethod("getInstance").invoke(null);
            Object info = dmg.getClass().getMethod("getDisplayInfo", int.class).invoke(dmg, displayId);
            return info.getClass().getField("displayGroupId").getInt(info);
        } catch (Throwable ignored) {
            return DISPLAY_GROUP_UNKNOWN;
        }
    }

    private static int queryDisplayState(int displayId) {
        try {
            Object dmg = Class.forName("android.hardware.display.DisplayManagerGlobal")
                    .getMethod("getInstance").invoke(null);
            Object info = dmg.getClass().getMethod("getDisplayInfo", int.class).invoke(dmg, displayId);
            return info.getClass().getField("state").getInt(info);
        } catch (Throwable ignored) {
            return DISPLAY_STATE_UNKNOWN;
        }
    }

    private Set<String> queryLauncherPackages() {
        Set<String> resolved = new LinkedHashSet<>();
        if (shellCtx == null) {
            return resolved;
        }
        try {
            PackageManager pm = shellCtx.getPackageManager();
            if (pm == null) {
                return resolved;
            }
            Intent homeIntent = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME);
            List<ResolveInfo> list = pm.queryIntentActivities(homeIntent, 0);
            if (list != null) {
                for (ResolveInfo ri : list) {
                    if (ri != null && ri.activityInfo != null && ri.activityInfo.packageName != null) {
                        String p = ri.activityInfo.packageName.trim().toLowerCase(Locale.ROOT);
                        if (!p.isEmpty()) {
                            resolved.add(p);
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return resolved;
    }

    static boolean isLauncherPackage(String pkg, Set<String> dynamicLaunchers) {
        if (dynamicLaunchers != null && !dynamicLaunchers.isEmpty()) {
            return AppMatcher.isLauncherPackage(pkg, dynamicLaunchers);
        }
        return isLauncherPackage(pkg);
    }

    static boolean isLauncherPackage(String pkg) {
        if (pkg == null) return false;
        String low = pkg.trim().toLowerCase(Locale.ROOT);
        if (low.isEmpty()) return false;
        return low.contains("launcher")
                || low.contains("lawnchair")
                || low.contains("trebuchet")
                || "com.miui.home".equals(low)
                || "com.oppo.home".equals(low);
    }

    private static Throwable unwrap(Throwable t) {
        return (t instanceof InvocationTargetException && t.getCause() != null) ? t.getCause() : t;
    }

    private boolean safeDismissChromeMenu(int displayId) {
        try {
            boolean menuObservedBefore = ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(
                    snapshotTreeNodesAsMaps(displayId));
            if (!injectKeyWithModifiers(displayId, KeyEvent.KEYCODE_ESCAPE, 0)) {
                return false;
            }
            if (!menuObservedBefore) {
                return false;
            }
            Thread.sleep(150L);
            List<Map<String, Object>> postNodes = snapshotTreeNodesAsMaps(displayId);
            return !postNodes.isEmpty() && !ChromeVirtualDisplayHelper.isChromeOverflowMenuVisible(postNodes);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isTargetBlockedByOwner(OwnerPolicy ownerPolicy, String target) {
        if (ownerPolicy == null || target == null) {
            return false;
        }
        String clean = target.trim();
        if (clean.isEmpty()) {
            return false;
        }
        int slash = clean.indexOf('/');
        String pkgOnly = slash >= 0 ? clean.substring(0, slash) : clean;
        return !pkgOnly.isEmpty() && ownerPolicy.blocksAny(Collections.singletonList(pkgOnly));
    }

    private static String optNonNullString(JSONObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.isNull(key)) {
            return "";
        }
        Object raw = obj.opt(key);
        if (raw == null || raw == JSONObject.NULL) {
            return "";
        }
        return String.valueOf(raw).trim();
    }

    private static JSONObject err(String message) throws Exception {
        return new JSONObject().put("ok", false).put("error", message);
    }

    private static JSONObject errWithCode(String cmd, String code, String message) throws Exception {
        return new JSONObject().put("ok", false).put("cmd", cmd).put("error_code", code).put("error", message);
    }
}
