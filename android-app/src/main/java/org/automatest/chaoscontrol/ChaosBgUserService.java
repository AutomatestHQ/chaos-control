package org.automatest.chaoscontrol;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.UiAutomation;
import android.content.AttributionSource;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;
import android.os.SystemClock;
import android.system.Os;
import android.util.Base64;
import android.util.SparseArray;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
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
    private static final int DISPLAY_STATE_ON = 2;
    private static final int USER_ACTIVITY_EVENT_TOUCH = 2;
    private static final long FORCE_MOVE_SETTLE_POLL_MS = 200L;
    private static final int FORCE_MOVE_SETTLE_ATTEMPTS = 3;
    private static final long SCREENSHOT_WAIT_POLL_MS = 50L;
    private static final int SCREENSHOT_WAIT_ATTEMPTS = 12;

    private static final Pattern SAFE_PKG_OR_COMP = Pattern.compile("^[A-Za-z0-9._]+(/[A-Za-z0-9._$]+)?$");
    private static final Pattern SAFE_URI = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*://[^\\s]+$");

    private final Context shellCtx;
    private final Map<Integer, VirtualScreen> screens = new HashMap<>();
    private final AtomicLong cancelGen = new AtomicLong(0L);
    private volatile Integer primaryBgDisplayId = null;
    private volatile long lastCommandAt = System.currentTimeMillis();

    public ChaosBgUserService() {
        this(null);
    }

    public ChaosBgUserService(Context ignored) {
        if (Looper.getMainLooper() == null) {
            Looper.prepareMainLooper();
        }
        Context resolved;
        try {
            resolved = buildShellContext();
        } catch (Throwable t) {
            resolved = ignored;
        }
        this.shellCtx = resolved;
        startIdleDisplayReaper();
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
        try {
            JSONObject req = new JSONObject(requestJson == null || requestJson.isEmpty() ? "{}" : requestJson);
            String cmd = req.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
            JSONObject out = dispatch(cmd, req);
            return out.toString();
        } catch (Throwable t) {
            Throwable root = unwrap(t);
            try {
                return new JSONObject()
                        .put("ok", false)
                        .put("error", root.getClass().getSimpleName() + ": " + root.getMessage())
                        .toString();
            } catch (Exception e) {
                return "{\"ok\":false,\"error\":\"internal serialization error\"}";
            }
        }
    }

    private JSONObject dispatch(String cmd, JSONObject req) throws Exception {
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
                JSONObject status = existing.toStatusJson();
                if (checkDisplayGroup0Awake(group, mainState) != null) {
                    return status
                            .put("ok", false)
                            .put("error_code", "DISPLAY_GROUP_0_ASLEEP")
                            .put("main_display_state", mainState)
                            .put("error", "Background display shares display_group 0 while main Display 0 is asleep (state=" + mainState + ").");
                }
                return status.put("ok", true);
            }

            case "stop_bg":
            case "release": {
                cancelGen.incrementAndGet();
                int releasedCount = releaseAllDisplays();
                return new JSONObject().put("ok", true).put("released_count", releasedCount);
            }

            case "launch": {
                int displayId = resolveTargetDisplayId(req);
                boolean forceMove = req.optBoolean("force_move", false);
                String target = req.getString("package").trim();
                if (!SAFE_PKG_OR_COMP.matcher(target).matches()) {
                    return err("Invalid package or component name: " + target);
                }
                String pkgOnly = target.contains("/") ? target.substring(0, target.indexOf('/')) : target;
                if (displayId != 0) {
                    int group = queryDisplayGroup(displayId);
                    int mainState = queryDisplayState(0);
                    if (checkDisplayGroup0Awake(group, mainState) != null) {
                        return errWithCode(cmd, "DISPLAY_GROUP_0_ASLEEP",
                                "Background display " + displayId + " shares display_group 0 while main Display 0 is asleep (state=" + mainState + ").")
                                .put("display_id", displayId)
                                .put("display_group", group)
                                .put("main_display_state", mainState);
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
                boolean launchErrored = out.contains("Error:") || out.contains("Exception");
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
                        execProcess(Arrays.asList("/system/bin/am", "force-stop", pkgOnly), 6_000L);
                        out = execProcess(Arrays.asList(
                                "/system/bin/am", "start", "-S", "--display", String.valueOf(displayId), "-n", component), 10_000L);
                        trampolineRecovered = !out.contains("Error:") && !out.contains("Exception");
                    }
                }
                return new JSONObject()
                        .put("ok", !out.contains("Error:") && !out.contains("Exception"))
                        .put("display_id", displayId)
                        .put("component", component)
                        .put("trampoline_recovered", trampolineRecovered)
                        .put("recovery_method", recoveryMethod)
                        .put("stdout", out.trim());
            }

            case "deeplink": {
                int displayId = resolveTargetDisplayId(req);
                String uri = req.getString("uri").trim();
                if (!SAFE_URI.matcher(uri).matches()) {
                    return err("Rejected unsafe URI format.");
                }
                List<String> argv = new ArrayList<>(Arrays.asList(
                        "/system/bin/am", "start", "--display", String.valueOf(displayId),
                        "-a", "android.intent.action.VIEW", "-d", uri));
                String pkg = req.optString("package", "").trim();
                if (!pkg.isEmpty()) {
                    if (!SAFE_PKG_OR_COMP.matcher(pkg).matches()) {
                        return err("Invalid package filter: " + pkg);
                    }
                    argv.add(pkg);
                }
                pulseIfManaged(displayId);
                String out = execProcess(argv, 10_000L);
                return new JSONObject()
                        .put("ok", !out.contains("Error:"))
                        .put("display_id", displayId)
                        .put("stdout", out.trim());
            }

            case "tree": {
                int displayId = resolveTargetDisplayId(req);
                pulseIfManaged(displayId);
                int maxNodes = Math.max(10, Math.min(250, req.optInt("max_nodes", 80)));
                int[] metrics = queryDisplayMetrics(displayId);
                JSONObject tree = buildCompactTree(displayId, maxNodes);
                tree.put("ok", true);
                tree.put("display_id", displayId);
                tree.put("viewport", new JSONArray().put(metrics[0]).put(metrics[1]));
                return tree;
            }

            case "tap": {
                int displayId = resolveTargetDisplayId(req);
                int x = req.getInt("x");
                int y = req.getInt("y");
                execTap(displayId, x, y);
                return new JSONObject()
                        .put("ok", true)
                        .put("display_id", displayId)
                        .put("tap", new JSONArray().put(x).put(y));
            }

            case "swipe": {
                int displayId = resolveTargetDisplayId(req);
                int x1 = req.getInt("x1");
                int y1 = req.getInt("y1");
                int x2 = req.getInt("x2");
                int y2 = req.getInt("y2");
                int dur = Math.max(50, Math.min(5000, req.optInt("duration_ms", 300)));
                execSwipe(displayId, x1, y1, x2, y2, dur);
                return new JSONObject().put("ok", true).put("display_id", displayId);
            }

            case "type":
            case "replace_text": {
                int displayId = resolveTargetDisplayId(req);
                pulseIfManaged(displayId);
                String text = req.getString("text");
                boolean replaceAll = "replace_text".equals(cmd) || req.optBoolean("replace_existing", false);
                return injectFocusedUnicodeText(displayId, text, replaceAll).put("ok", true);
            }

            case "key": {
                int displayId = resolveTargetDisplayId(req);
                String rawKey = req.getString("keycode").trim().toUpperCase(Locale.ROOT);
                String code = mapKeyCode(rawKey);
                if (displayId != 0 && "3".equals(code)) {
                    return err("HOME has no launcher on an isolated background VirtualDisplay; use launch <package>.");
                }
                if ("4".equals(code) && req.optBoolean("forbid_root_back", false)) {
                    String fg = queryForegroundPackageOnDisplay(displayId);
                    String fgLow = fg == null ? "" : fg.trim().toLowerCase(Locale.ROOT);
                    if (fgLow.isEmpty() || isLauncherPackage(fgLow) || "com.android.systemui".equals(fgLow)) {
                        return err("ROOT_BACK_FORBIDDEN: BACK rejected at root activity on display " + displayId);
                    }
                }
                pulseIfManaged(displayId);
                execProcess(Arrays.asList(
                        "/system/bin/input", "-d", String.valueOf(displayId), "keyevent", code), 6_000L);
                return new JSONObject().put("ok", true).put("display_id", displayId).put("keycode", code);
            }

            case "screenshot": {
                int displayId = resolveTargetDisplayId(req);
                if (displayId == 0) {
                    return err("Screenshot capture is scoped to isolated background VirtualDisplays.");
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
                if (checkDisplayGroup0Awake(group, mainState) != null) {
                    return errWithCode(cmd, "DISPLAY_GROUP_0_ASLEEP",
                            "Background display " + displayId + " shares display_group 0 while main Display 0 is asleep (state=" + mainState + ").")
                            .put("display_id", displayId)
                            .put("display_group", group)
                            .put("main_display_state", mainState);
                }
                pulseIfManaged(displayId);
                int maxShort = req.optInt("max_short", 768);
                int maxLong = req.optInt("max_long", 1568);
                int quality = req.optInt("quality", 80);
                try {
                    return s.captureJpegJson(maxShort, maxLong, quality).put("ok", true);
                } catch (DisplayGroup0AsleepException asleep) {
                    return errWithCode(cmd, "DISPLAY_GROUP_0_ASLEEP", asleep.getMessage())
                            .put("display_id", displayId)
                            .put("display_group", 0)
                            .put("main_display_state", asleep.mainDisplayState);
                }
            }

            case "ui.assert_header": {
                int displayId = resolveTargetDisplayId(req);
                String expected = req.optString("expect_header", req.optString("text", "")).trim();
                JSONObject tree = buildCompactTree(displayId, 60);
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
                return new JSONObject().put("ok", matched).put("cmd", cmd).put("display_id", displayId).put("matched", matched);
            }

            case "ui.wait_tree_settle": {
                int displayId = resolveTargetDisplayId(req);
                int pollMs = Math.max(50, Math.min(500, req.optInt("poll_ms", 120)));
                JSONObject prev = buildCompactTree(displayId, 60);
                Thread.sleep(pollMs);
                JSONObject curr = buildCompactTree(displayId, 60);
                boolean settled = prev.optInt("returned_nodes", -1) == curr.optInt("returned_nodes", -2);
                return new JSONObject().put("ok", true).put("cmd", cmd).put("display_id", displayId).put("settled", settled);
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
                    excludedPkgs = extractExcludedPackages(req);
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
                Map<String, Object> matched = findMatchingNode(nodes, selText, selTarget, selDesc, selResId, selRef);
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
                    matched = findMatchingNode(nodes, selText, selTarget, selDesc, selResId, selRef);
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
                final Set<String> excludedPkgs;
                try {
                    selText = optStrictString(req, "text");
                    selTarget = optStrictString(req, "target");
                    selDesc = optStrictString(req, "content_desc");
                    selResId = optStrictString(req, "resource_id");
                    selRef = optStrictString(req, "node_ref");
                    excludedPkgs = extractExcludedPackages(req);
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
                Map<String, Object> matched = findMatchingNode(nodes, selText, selTarget, selDesc, selResId, selRef, true);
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

            case "ui.observe_state": {
                long tStart = System.nanoTime();
                final Set<String> excludedPkgs;
                try {
                    excludedPkgs = extractExcludedPackages(req);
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
                String reportedFg = excludedPkgs.isEmpty()
                        ? fgPkg
                        : (safeTrim(fgPkg).isEmpty()
                                ? "[UNKNOWN_PACKAGE]"
                                : (excludedPkgs.contains(safeTrim(fgPkg)) ? "[MASKED_PACKAGE]" : fgPkg));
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

            default:
                return err("Unsupported command: " + cmd);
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

    private void startIdleDisplayReaper() {
        Thread t = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(30_000L);
                } catch (InterruptedException e) {
                    return;
                }
                if (System.currentTimeMillis() - lastCommandAt > IDLE_RELEASE_MS) {
                    releaseAllDisplays();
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
            if (nodeStr(m, "package").isEmpty()) {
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
            if (!wantDescLow.isEmpty() && !nDescLow.contains(wantDescLow)) continue;
            if (!wantTextLow.isEmpty() && !nTextLow.contains(wantTextLow)) continue;
            if (!wantTarget.isEmpty() && !(nTextLow.contains(wantTargetLow)
                    || nDescLow.contains(wantTargetLow)
                    || nId.toLowerCase(Locale.ROOT).contains(wantTargetLow)
                    || nResId.toLowerCase(Locale.ROOT).contains(wantTargetLow)
                    || nRef.equals(wantTarget))) {
                continue;
            }
            return n;
        }
        return null;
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

    private static String execProcess(List<String> argv, long timeoutMs) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(argv);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
        }
        p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
        return sb.toString();
    }

    private static String mapKeyCode(String name) {
        switch (name) {
            case "BACK": return "4";
            case "HOME": return "3";
            case "ENTER": return "66";
            case "DEL":
            case "BACKSPACE": return "67";
            case "APP_SWITCH":
            case "RECENTS": return "187";
            case "TAB": return "61";
            case "ESCAPE": return "111";
            case "SEARCH": return "84";
            default:
                if (!name.matches("^\\d{1,4}$")) {
                    throw new IllegalArgumentException("Unsupported keycode: " + name);
                }
                return name;
        }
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
        } catch (Throwable ignored) {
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
        } catch (Throwable ignored) {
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

    private static final class DisplayGroup0AsleepException extends IllegalStateException {
        final int mainDisplayState;

        DisplayGroup0AsleepException(int displayId, int mainDisplayState) {
            super("Background display " + displayId + " shares display_group 0 while main Display 0 is asleep (state=" + mainDisplayState + ").");
            this.mainDisplayState = mainDisplayState;
        }
    }

    static String checkDisplayGroup0Awake(int displayGroupId, int mainDisplayState) {
        return (displayGroupId == 0 && mainDisplayState != DISPLAY_STATE_ON)
                ? "DISPLAY_GROUP_0_ASLEEP"
                : null;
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

    private JSONObject buildCompactTree(int displayId, int maxNodes) throws Exception {
        return buildCompactTree(displayId, maxNodes, null);
    }

    private JSONObject buildCompactTree(int displayId, int maxNodes, String[] fgPkgOut) throws Exception {
        return withDisplayWindows(displayId, windows -> {
            if (fgPkgOut != null && fgPkgOut.length > 0) {
                fgPkgOut[0] = findForegroundPackage(windows);
            }
            JSONArray items = new JSONArray();
            int[] totalVisited = {0};
            int[] labeledCount = {0};

            if (windows != null) {
                for (int i = windows.size() - 1; i >= 0; i--) {
                    AccessibilityNodeInfo root = windows.get(i).getRoot();
                    if (root != null) {
                        String rootPkg = root.getPackageName() == null ? "" : root.getPackageName().toString().trim();
                        collectCompactNodes(root, rootPkg, 0, maxNodes, items, totalVisited, labeledCount);
                    }
                }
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
                    .put("total_xml_nodes", totalVisited[0])
                    .put("returned_nodes", items.length())
                    .put("nodes", items);
        });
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
        String text = n.getText() == null ? "" : n.getText().toString().trim();
        String desc = n.getContentDescription() == null ? "" : n.getContentDescription().toString().trim();
        String resId = n.getViewIdResourceName() == null ? "" : n.getViewIdResourceName().trim();
        String rawPkg = n.getPackageName() == null ? "" : n.getPackageName().toString().trim();
        String pkg = rawPkg.isEmpty() ? safeTrim(inheritedPkg) : rawPkg;
        String clsFull = n.getClassName() == null ? "" : n.getClassName().toString();
        boolean clickable = n.isClickable();
        boolean editable = n.isEditable() || clsFull.contains("EditText");
        boolean scrollable = n.isScrollable();
        boolean focused = n.isFocused();

        if (!text.isEmpty() || !desc.isEmpty() || !resId.isEmpty() || clickable || editable || scrollable || focused) {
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
                boolean isPw = n.isPassword();
                if (isPw) item.put("password", true);
                if (!n.isEnabled()) item.put("enabled", false);
                if (!text.isEmpty()) item.put("text", isPw ? "[REDACTED_PASSWORD]" : text);
                if (!desc.isEmpty()) item.put("desc", isPw ? "[REDACTED_PASSWORD]" : desc);
                if (!resId.isEmpty()) item.put("resource_id", resId);
                if (!shortId.isEmpty()) item.put("id", shortId);

                JSONArray flags = new JSONArray();
                if (clickable) flags.put("clickable");
                if (editable) flags.put("editable");
                if (scrollable) flags.put("scrollable");
                if (focused) flags.put("focused");
                if (n.isChecked()) flags.put("checked");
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

    private JSONObject injectFocusedUnicodeText(int displayId, String text, boolean replaceAll) throws Exception {
        return withDisplayWindows(displayId, windows -> {
            JSONObject res = new JSONObject();
            AccessibilityNodeInfo target = null;
            if (windows != null) {
                for (AccessibilityWindowInfo w : windows) {
                    AccessibilityNodeInfo root = w.getRoot();
                    if (root != null) {
                        AccessibilityNodeInfo f = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
                        if (f != null && f.isEditable()) {
                            target = f;
                            break;
                        }
                    }
                }
            }
            if (target == null) {
                return res.put("typed", false).put("reason", "No editable field holds focus on display " + displayId);
            }
            final int lo;
            final String merged;
            if (replaceAll) {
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
            if (!target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
                return res.put("typed", false).put("reason", "Focused node rejected ACTION_SET_TEXT");
            }
            int caret = replaceAll ? text.length() : (lo + text.length());
            Bundle sel = new Bundle();
            sel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_START_INT, caret);
            sel.putInt(AccessibilityNodeInfo.ACTION_ARGUMENT_SELECTION_END_INT, caret);
            target.performAction(AccessibilityNodeInfo.ACTION_SET_SELECTION, sel);

            res.put("typed", true).put("display_id", displayId);
            if (target.isPassword()) {
                return res.put("verified", JSONObject.NULL);
            }
            target.refresh();
            CharSequence after = target.getText();
            return res.put("verified", after != null && after.toString().contains(text))
                    .put("value", after == null ? "" : after.toString());
        });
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
                    if (queryDisplayGroup(displayId) != 0) {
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

            VirtualDisplay vd;
            boolean isTrusted = true;
            try {
                vd = dm.createVirtualDisplay("chaoscontrol-bg", w, h, dpi, reader.getSurface(), flags(true));
            } catch (SecurityException se) {
                isTrusted = false;
                vd = dm.createVirtualDisplay("chaoscontrol-bg", w, h, dpi, reader.getSurface(), flags(false));
            }
            if (vd == null) {
                reader.close();
                ht.quitSafely();
                throw new IllegalStateException("createVirtualDisplay returned null");
            }
            return new VirtualScreen(vd, reader, ht, isTrusted, w, h, dpi);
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
                    throw new IllegalStateException("No frame rendered on background display " + displayId + " yet; launch an app first.");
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
            Bitmap scaled = scale < 1.0 ? Bitmap.createScaledBitmap(snap, ow, oh, true) : snap;
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            scaled.compress(Bitmap.CompressFormat.JPEG, quality, bos);
            return new JSONObject()
                    .put("display_id", displayId)
                    .put("width", ow)
                    .put("height", oh)
                    .put("raw_width", rw)
                    .put("raw_height", rh)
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
            return 0;
        }
    }

    private static int queryDisplayState(int displayId) {
        try {
            Object dmg = Class.forName("android.hardware.display.DisplayManagerGlobal")
                    .getMethod("getInstance").invoke(null);
            Object info = dmg.getClass().getMethod("getDisplayInfo", int.class).invoke(dmg, displayId);
            return info.getClass().getField("state").getInt(info);
        } catch (Throwable ignored) {
            return DISPLAY_STATE_ON;
        }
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

    private static JSONObject err(String message) throws Exception {
        return new JSONObject().put("ok", false).put("error", message);
    }

    private static JSONObject errWithCode(String cmd, String code, String message) throws Exception {
        return new JSONObject().put("ok", false).put("cmd", cmd).put("error_code", code).put("error", message);
    }
}
