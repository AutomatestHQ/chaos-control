package org.automatest.chaoscontrol;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Path;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.util.Base64;
import android.util.Log;
import android.view.Display;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Opt-in, non-exported AccessibilityService fallback used only when Shizuku (uid 2000) is unavailable.
 *
 * Security guarantees:
 *   - android:exported="false", android:isAccessibilityTool="false" in chaos_accessibility_config.xml
 *   - Zero exported command surfaces or BroadcastReceivers; invoked strictly in-process.
 *   - Never reads TYPE_INPUT_METHOD events or keyboard keystrokes.
 *   - Enforces ChaosConfigStore.allowMainDisplay() and OwnerPolicy across ALL visible windows.
 */
public final class ChaosAccessibilityService extends AccessibilityService {
    private static final String TAG = "ChaosA11yService";
    private static final int MAX_TREE_SCAN = 4500;
    private static final int MAX_TREE_DEPTH = 75;
    private static final int MAX_CLICKABLE_ANCESTOR_DEPTH = 12;
    private static final Object CLIPBOARD_LOCK = new Object();
    private static final long A11Y_MIN_FRAME_INTERVAL_MS = 350L;
    private static final long A11Y_MAX_FRAME_INTERVAL_MS = 1_050L;
    private static final int A11Y_MAX_FPS = 3;
    private static final ExecutorService SCREENSHOT_EXEC = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "chaoscontrol-a11y-shot");
        t.setDaemon(true);
        return t;
    });

    private final Object a11yStreamLock = new Object();
    private final Set<String> a11yStreamViewers = new LinkedHashSet<>();
    private String a11yActiveWriter = null;
    private String a11yActiveWriterSpki = "";
    private long a11yGenerationEpoch = 1L;
    private int a11yTargetFps = 2;
    private long a11yFrameIntervalMs = A11Y_MIN_FRAME_INTERVAL_MS;
    private long a11yLastCaptureElapsedMs = 0L;

    private static volatile ChaosAccessibilityService activeInstance;

    static boolean isAvailable() {
        return activeInstance != null;
    }

    static ChaosAccessibilityService instanceOrNull() {
        return activeInstance;
    }

    @Override
    protected void onServiceConnected() {
        super.onServiceConnected();
        activeInstance = this;
    }

    @Override
    public boolean onUnbind(Intent intent) {
        if (activeInstance == this) {
            activeInstance = null;
        }
        return super.onUnbind(intent);
    }

    @Override
    public void onDestroy() {
        if (activeInstance == this) {
            activeInstance = null;
        }
        super.onDestroy();
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        // Intentionally never reads TYPE_INPUT_METHOD or keystroke text payloads.
        if (event == null || event.getEventType() == AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED) {
            return;
        }
    }

    @Override
    public void onInterrupt() {
        // No persistent speech/gesture state held.
    }

    static JSONObject executeFallbackRpc(
            JSONObject req,
            OwnerPolicy ownerPolicy,
            boolean paused,
            boolean allowMainDisplay
    ) {
        ChaosAccessibilityService svc = activeInstance;
        if (svc == null) {
            return errJson("A11Y_UNAVAILABLE", "Accessibility fallback service is not enabled by the owner.");
        }
        return svc.handleInternalRpc(req, ownerPolicy, paused, allowMainDisplay);
    }

    private static final class PasteResult {
        final boolean ok;
        final String reason;

        PasteResult(boolean ok, String reason) {
            this.ok = ok;
            this.reason = reason;
        }
    }

    static String formatWakeDiagnostic(int displayId, int displayState, String surface) {
        boolean stateKnown = displayState > Display.STATE_UNKNOWN;
        String normSurface = surface == null ? "" : surface.trim().toLowerCase(Locale.ROOT);
        String safeSurface = ShaftMcpMobileAdapter.MiniJson.stringify(normSurface, false);
        return "{\"display_id\":" + displayId
                + ",\"main_display_state\":" + displayState
                + ",\"display_state_known\":" + stateKnown
                + ",\"execution_surface\":" + safeSurface + "}";
    }

    private int queryDefaultDisplayState() {
        try {
            DisplayManager dm = getSystemService(DisplayManager.class);
            if (dm == null) {
                return -1;
            }
            Display d = dm.getDisplay(Display.DEFAULT_DISPLAY);
            return d == null ? -1 : d.getState();
        } catch (Throwable t) {
            Log.w(TAG, "queryDefaultDisplayState failed: " + t.getClass().getSimpleName());
            return -1;
        }
    }

    private static JSONObject attachWakeDiagnostic(JSONObject resp, int displayId, int displayState, String surface) {
        try {
            String wakeDiag = formatWakeDiagnostic(displayId, displayState, surface);
            JSONObject diag = new JSONObject(wakeDiag);
            resp.put("display_id", diag.getInt("display_id"))
                    .put("main_display_state", diag.getInt("main_display_state"))
                    .put("display_state_known", diag.getBoolean("display_state_known"))
                    .put("execution_surface", diag.getString("execution_surface"))
                    .put("wake_diagnostic", wakeDiag);
        } catch (Exception ignored) {
        }
        return resp;
    }

    private JSONObject handleInternalRpc(
            JSONObject req,
            OwnerPolicy ownerPolicy,
            boolean paused,
            boolean allowMainDisplay
    ) {
        String cmd = req.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
        String effCmd = OwnerPolicy.resolvePolicyCommand(cmd, req.optString("keycode", ""));
        String surface = req.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
        boolean isForeground = "foreground".equals(surface);
        try {
            boolean isExempt = "ping".equals(effCmd) || "stop_bg".equals(effCmd)
                    || "session.close".equals(effCmd) || "guide.clear".equals(effCmd);
            boolean isEscape = "home".equals(effCmd) || "back".equals(effCmd);
            OwnerPolicy effectivePolicy = ownerPolicy == null
                    ? ShizukuBridgeManager.get(this).buildOwnerPolicy()
                    : ownerPolicy;
            boolean effectiveAllowMain = effectivePolicy.effectiveAllowMainDisplay(allowMainDisplay);
            if (!isExempt && isForeground) {
                String fgErr = ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy(surface, effectiveAllowMain, false);
                if (fgErr != null) {
                    return attachWakeDiagnostic(
                            errJson(fgErr, "Foreground Display-0 attach denied by owner policy: Allow Main Screen is OFF."),
                            Display.DEFAULT_DISPLAY, queryDefaultDisplayState(), surface);
                }
            } else if (!isExempt && !effectiveAllowMain) {
                return errJson("MAIN_DISPLAY_LOCKED",
                        "Accessibility fallback targets the main display; Allow Main Screen is OFF.");
            }
            List<AccessibilityWindowInfo> windows = safeGetWindows();
            Set<String> visiblePkgs = collectVisiblePackages(windows);
            if (!isExempt && !isEscape && isForeground) {
                String fgErr = ShaftMcpMobileAdapter.evaluateForegroundAttachPolicy(
                        surface, effectiveAllowMain, effectivePolicy.blocksAny(visiblePkgs));
                if (fgErr != null) {
                    return attachWakeDiagnostic(
                            errJson(fgErr, "Foreground Display-0 attach denied: owner-blocked package visible."),
                            Display.DEFAULT_DISPLAY, queryDefaultDisplayState(), surface);
                }
            }
            String targetPkg = req.optString("package", "").trim();
            OwnerPolicy.Decision dec = effectivePolicy.evaluateStep(effCmd, targetPkg, visiblePkgs, paused);
            if (!dec.allowed) {
                JSONObject denied = errJson(dec.errorCode, dec.reason);
                return isForeground
                        ? attachWakeDiagnostic(denied, Display.DEFAULT_DISPLAY, queryDefaultDisplayState(), surface)
                        : denied;
            }

            JSONObject resp;
            switch (cmd) {
                case "ping":
                    resp = new JSONObject()
                            .put("ok", true)
                            .put("backend", "accessibility_fallback")
                            .put("display_id", Display.DEFAULT_DISPLAY)
                            .put("visible_windows", windows.size());
                    break;

                case "session.close":
                    resp = new JSONObject()
                            .put("ok", true)
                            .put("backend", "accessibility_fallback")
                            .put("display_id", Display.DEFAULT_DISPLAY);
                    break;

                case "ui.rehydrate_observation": {
                    String spillSha = req.optString("spill_sha256", "").trim();
                    if (!spillSha.matches("^[0-9a-f]{64}$")) {
                        resp = errJson("INVALID_SPILL_ID", "spill_sha256 must be 64 lowercase hex chars");
                    } else {
                        resp = errJson("SPILL_EVICTED", "No local spill entry on device for " + spillSha);
                    }
                    break;
                }

                case "tree":
                case "ui.tree":
                case "ui.observe_state": {
                    int maxNodes = Math.max(10, Math.min(250, req.optInt("max_nodes", 80)));
                    String coordSpace;
                    try {
                        coordSpace = AndroidTreeCompact.normalizeCoordSpace(req.optString("coord_space", "px"));
                    } catch (IllegalArgumentException iae) {
                        resp = errJson("INVALID_COORD_SPACE", iae.getMessage());
                        break;
                    }
                    resp = buildTree(windows, maxNodes, coordSpace)
                            .put("ok", true)
                            .put("backend", "accessibility_fallback")
                            .put("display_id", Display.DEFAULT_DISPLAY);
                    break;
                }

                case "tap":
                case "ui.tap": {
                    int x = req.getInt("x");
                    int y = req.getInt("y");
                    int longPressMs = Math.max(0, Math.min(5000, req.optInt("long_press_ms", 0)));
                    boolean doubleTap = req.optBoolean("double", false);
                    boolean dispatched;
                    if (doubleTap) {
                        dispatched = dispatchTap(x, y, 50L) && sleepQuiet(80L) && dispatchTap(x, y, 50L);
                    } else if (longPressMs > 0) {
                        dispatched = dispatchTap(x, y, longPressMs);
                    } else {
                        AccessibilityNodeInfo hit = findNodeAt(windows, x, y);
                        AccessibilityNodeInfo clickable = findClickableAncestor(hit, MAX_CLICKABLE_ANCESTOR_DEPTH);
                        dispatched = (clickable != null && clickable.performAction(AccessibilityNodeInfo.ACTION_CLICK))
                                || dispatchTap(x, y, 50L);
                    }
                    resp = new JSONObject()
                            .put("ok", dispatched)
                            .put("backend", "accessibility_fallback")
                            .put("display_id", Display.DEFAULT_DISPLAY)
                            .put("tap", new JSONArray().put(x).put(y));
                    break;
                }

                case "swipe":
                case "ui.swipe": {
                    int x1 = req.getInt("x1");
                    int y1 = req.getInt("y1");
                    int x2 = req.getInt("x2");
                    int y2 = req.getInt("y2");
                    long dur = Math.max(50L, Math.min(5000L, req.optLong("duration_ms", 300L)));
                    boolean ok = dispatchSwipe(x1, y1, x2, y2, dur);
                    resp = new JSONObject()
                            .put("ok", ok)
                            .put("backend", "accessibility_fallback")
                            .put("display_id", Display.DEFAULT_DISPLAY);
                    break;
                }

                case "type":
                case "replace_text":
                case "ui.paste_text": {
                    String text = req.getString("text");
                    boolean replaceAll = "replace_text".equals(cmd) || req.optBoolean("replace_existing", false)
                            || req.optBoolean("clear_first", false);
                    boolean preferPaste = "ui.paste_text".equals(cmd);
                    resp = performTextInsert(windows, text, replaceAll, preferPaste)
                            .put("backend", "accessibility_fallback")
                            .put("display_id", Display.DEFAULT_DISPLAY);
                    break;
                }

                case "key":
                case "ui.key": {
                    String kcVal = optNonNullString(req, "keycode");
                    String kc = (!kcVal.isEmpty() ? kcVal : optNonNullString(req, "key")).toUpperCase(Locale.ROOT);
                    if (kc.isEmpty()) {
                        resp = errJson("MISSING_FIELD", "key requires 'keycode' (accessibility fallback supports global action keycodes only).")
                                .put("missing_field", "keycode");
                        break;
                    }
                    int globalAction = mapGlobalAction(kc);
                    if (globalAction < 0) {
                        resp = errJson("UNSUPPORTED_A11Y_KEY", "Keycode unsupported in accessibility fallback: " + kc);
                    } else {
                        boolean ok = performGlobalAction(globalAction);
                        resp = new JSONObject().put("ok", ok).put("backend", "accessibility_fallback").put("keycode", kc);
                    }
                    break;
                }

                case "screenshot":
                case "ui.screenshot":
                    try {
                        String profileArg = req.isNull("profile") ? "balanced" : req.optString("profile", "balanced");
                        resp = captureScreenshotCompat(profileArg);
                    } catch (IllegalArgumentException iae) {
                        String msg = iae.getMessage() == null ? "" : iae.getMessage();
                        String errCode = msg.startsWith("INVALID_DIMENSIONS")
                                ? "INVALID_DIMENSIONS"
                                : "INVALID_SCREENSHOT_PROFILE";
                        resp = errJson(errCode, msg);
                    }
                    break;

                case "stream.start":
                    resp = handleA11yStreamStart(req);
                    break;

                case "stream.stop":
                    resp = handleA11yStreamStop(req);
                    break;

                case "stream.status":
                    resp = handleA11yStreamStatus();
                    break;

                case "stream.frame":
                    resp = handleA11yStreamFrame(req);
                    break;

                case "stream.input":
                    resp = handleA11yStreamInput(req, windows);
                    break;

                default: {
                    String hint = MobileCommandHints.mobileCommandHint(cmd);
                    String detail = "Unsupported command in accessibility fallback: " + cmd;
                    if (!hint.isEmpty()) {
                        detail = detail + " Hint: " + hint;
                    }
                    resp = errJson("A11Y_UNSUPPORTED_CMD", detail);
                    break;
                }
            }
            return isForeground
                    ? attachWakeDiagnostic(resp, Display.DEFAULT_DISPLAY, queryDefaultDisplayState(), surface)
                    : resp;
        } catch (Throwable t) {
            return errJson("A11Y_ERROR", t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    private List<AccessibilityWindowInfo> safeGetWindows() {
        try {
            List<AccessibilityWindowInfo> list = getWindows();
            return list == null ? new ArrayList<>() : list;
        } catch (Throwable t) {
            Log.w(TAG, "safeGetWindows failed: " + t.getClass().getSimpleName());
            return new ArrayList<>();
        }
    }

    private static Set<String> collectVisiblePackages(List<AccessibilityWindowInfo> windows) {
        Set<String> pkgs = new LinkedHashSet<>();
        for (AccessibilityWindowInfo w : windows) {
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue;
            }
            AccessibilityNodeInfo root = w.getRoot();
            String p = (root != null && root.getPackageName() != null)
                    ? root.getPackageName().toString().trim()
                    : "";
            if (p.isEmpty()) {
                if (w.getType() == AccessibilityWindowInfo.TYPE_APPLICATION
                        || (w.getType() == AccessibilityWindowInfo.TYPE_SYSTEM && (w.isActive() || w.isFocused()))) {
                    pkgs.add("");
                }
                continue;
            }
            pkgs.add(p);
        }
        return pkgs;
    }

    private JSONObject buildTree(List<AccessibilityWindowInfo> windows, int maxNodes, String coordSpace) throws Exception {
        List<AndroidTreeCompact.NodeSnapshot> collected = new ArrayList<>();
        List<int[]> appWindowBounds = new ArrayList<>();
        int[] visited = {0};
        boolean keyboardVisible = false;
        List<AccessibilityWindowInfo> orderedWindows = new ArrayList<>(windows);
        orderedWindows.sort((a, b) -> {
            if (a == null && b == null) return 0;
            if (a == null) return 1;
            if (b == null) return -1;
            android.graphics.Rect ba = new android.graphics.Rect();
            android.graphics.Rect bb = new android.graphics.Rect();
            a.getBoundsInScreen(ba);
            b.getBoundsInScreen(bb);
            AccessibilityNodeInfo ra = a.getRoot();
            AccessibilityNodeInfo rb = b.getRoot();
            String pa = (ra != null && ra.getPackageName() != null) ? ra.getPackageName().toString() : "";
            String pb = (rb != null && rb.getPackageName() != null) ? rb.getPackageName().toString() : "";
            return AndroidTreeCompact.compareWindowRoot(
                    a.getLayer(), a.getType(), pa, ba.left, ba.top, ba.right, ba.bottom,
                    b.getLayer(), b.getType(), pb, bb.left, bb.top, bb.right, bb.bottom);
        });
        for (AccessibilityWindowInfo w : orderedWindows) {
            if (w == null) continue;
            if (w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                keyboardVisible = true;
                continue;
            }
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) continue;
            int zOrder = w.getLayer();
            String rootPkg = root.getPackageName() == null ? "" : root.getPackageName().toString().trim();
            // AccessibilityWindowInfo does not expose compositor alpha, so translucent bottom sheets,
            // dialogs, and scrims cannot be distinguished from opaque windows. Annotate lower-zOrder
            // nodes as possibly_occluded instead of destructively dropping them (avoids false ELEMENT_NOT_FOUND).
            if (w.getType() == AccessibilityWindowInfo.TYPE_APPLICATION
                    && root.isVisibleToUser()
                    && appWindowBounds.size() < AndroidTreeCompact.MAX_OCCLUDERS) {
                Rect wb = new Rect();
                w.getBoundsInScreen(wb);
                if (wb.right > wb.left && wb.bottom > wb.top) {
                    appWindowBounds.add(new int[]{wb.left, wb.top, wb.right, wb.bottom, zOrder});
                }
            }
            List<AndroidTreeCompact.NodeSnapshot> rawItems = new ArrayList<>();
            collectNodeSnapshots(root, rootPkg, 0, maxNodes, rawItems, visited, zOrder);
            collected.addAll(rawItems);
        }
        collected.sort((a, b) -> Integer.compare(b.zOrder, a.zOrder));
        List<AndroidTreeCompact.NodeSnapshot> culled = AndroidTreeCompact.cullOccluded(collected);
        List<AndroidTreeCompact.NodeSnapshot> deduped = AndroidTreeCompact.withoutRepeats(culled);
        List<AndroidTreeCompact.NodeSnapshot> ordered = AndroidTreeCompact.sortRowOrder(deduped);
        AndroidTreeCompact.TreeSignature sig = AndroidTreeCompact.TreeSignature.compute(ordered);

        android.util.DisplayMetrics dm = getResources().getDisplayMetrics();
        int sw = dm != null ? dm.widthPixels : 1080;
        int sh = dm != null ? dm.heightPixels : 2340;
        int dpi = dm != null ? dm.densityDpi : 450;

        JSONArray arr = new JSONArray();
        int count = Math.min(maxNodes, ordered.size());
        for (int i = 0; i < count; i++) {
            AndroidTreeCompact.NodeSnapshot n = ordered.get(i);
            int[] cb = AndroidTreeCompact.convertBounds(n.left, n.top, n.right, n.bottom, sw, sh, dpi, coordSpace);
            JSONObject item = new JSONObject();
            item.put("ref", "@n" + (i + 1));
            item.put("class", n.cls);
            if (!n.pkg.isEmpty()) item.put("package", n.pkg);
            item.put("bounds", new JSONArray().put(cb[0]).put(cb[1]).put(cb[2]).put(cb[3]));
            item.put("center", new JSONArray().put((cb[0] + cb[2]) / 2).put((cb[1] + cb[3]) / 2));
            if (AndroidTreeCompact.isOverlappedByHigherZWindow(n, appWindowBounds)) {
                item.put("possibly_occluded", true);
            }
            if (n.flags.contains("password")) item.put("password", true);
            if (!n.flags.contains("enabled")) item.put("enabled", false);
            if (!n.text.isEmpty()) item.put("text", n.text);
            if (!n.desc.isEmpty()) item.put("desc", n.desc);
            if (!n.hint.isEmpty()) item.put("hint", n.hint);
            if (!n.id.isEmpty()) {
                item.put("id", n.id.contains(":id/") ? n.id.substring(n.id.indexOf(":id/") + 4) : n.id);
                if (n.id.contains(":id/")) {
                    item.put("resource_id", n.id);
                }
            }
            if (n.selected) item.put("selected", true);
            item.put("checked", n.checkedState);
            JSONArray cleanFlags = new JSONArray();
            for (String fl : n.flags) {
                if (!"password".equals(fl)) {
                    cleanFlags.put(fl);
                }
            }
            item.put("flags", cleanFlags);
            arr.put(item);
        }
        return new JSONObject()
                .put("coord_space", coordSpace)
                .put("keyboard_visible", keyboardVisible)
                .put("tree_signature", sig.sha256Hex)
                .put("total_xml_nodes", visited[0])
                .put("returned_nodes", arr.length())
                .put("nodes", arr);
    }

    private static void collectNodeSnapshots(
            AccessibilityNodeInfo n,
            String inheritedPkg,
            int depth,
            int maxNodes,
            List<AndroidTreeCompact.NodeSnapshot> out,
            int[] visited,
            int zOrder
    ) {
        if (visited[0]++ >= MAX_TREE_SCAN || depth > MAX_TREE_DEPTH || out.size() >= maxNodes * 2) {
            return;
        }
        boolean isPw = n.isPassword();
        String text = isPw ? "[REDACTED_PASSWORD]" : (n.getText() == null ? "" : n.getText().toString().trim());
        String desc = isPw ? "[REDACTED_PASSWORD]" : (n.getContentDescription() == null ? "" : n.getContentDescription().toString().trim());
        String hint = AndroidTreeCompact.extractTextHint(n.getHintText() == null ? "" : n.getHintText().toString(), isPw);
        String resId = n.getViewIdResourceName() == null ? "" : n.getViewIdResourceName().trim();
        String pkg = n.getPackageName() == null ? inheritedPkg : n.getPackageName().toString().trim();
        if (pkg.isEmpty()) pkg = inheritedPkg;
        String clsFull = n.getClassName() == null ? "" : n.getClassName().toString();
        String shortCls = clsFull.contains(".") ? clsFull.substring(clsFull.lastIndexOf('.') + 1) : clsFull;
        boolean clickable = n.isClickable();
        boolean editable = ChaosBgUserService.isEditableNode(n);
        boolean scrollable = n.isScrollable();
        boolean focused = n.isFocused();
        boolean selected = n.isSelected();
        String checkedState = ChaosBgUserService.readTriStateChecked(n);

        if (!text.isEmpty() || !desc.isEmpty() || !hint.isEmpty() || !resId.isEmpty()
                || clickable || editable || scrollable || focused || selected) {
            Rect b = new Rect();
            n.getBoundsInScreen(b);
            if (b.right > b.left && b.bottom > b.top) {
                List<String> flags = new ArrayList<>(AndroidTreeCompact.buildFlagsList(
                        clickable, editable, scrollable, focused, selected, checkedState, n.isEnabled()));
                if (isPw) {
                    flags.add("password");
                }
                out.add(new AndroidTreeCompact.NodeSnapshot(
                        pkg, shortCls, resId, text, desc, hint,
                        b.left, b.top, b.right, b.bottom, flags, selected, checkedState,
                        false, zOrder));
            }
        }
        int count = n.getChildCount();
        for (int i = 0; i < count; i++) {
            AccessibilityNodeInfo child = n.getChild(i);
            if (child != null) {
                collectNodeSnapshots(child, pkg, depth + 1, maxNodes, out, visited, zOrder);
            }
        }
    }

    private JSONObject performTextInsert(
            List<AccessibilityWindowInfo> windows,
            String text,
            boolean replaceAll,
            boolean preferPaste
    ) throws Exception {
        AccessibilityNodeInfo target = findFocusedEditableRecursive(windows);
        if (target == null) {
            String reason = replaceAll
                    ? TextInsertPolicy.webViewReplaceFallbackDiagnostic(
                            true, ChaosBgUserService.hasWebViewContext(windows), false)
                    : "No editable node holds focus";
            return new JSONObject()
                    .put("ok", false)
                    .put("typed", false)
                    .put("committed", false)
                    .put("stage", TextInsertPolicy.STAGE_FOCUS)
                    .put("method", "none")
                    .put("reason", reason);
        }
        boolean isPw = target.isPassword();
        boolean isEditable = ChaosBgUserService.isEditableNode(target);
        CharSequence hintCs = target.getHintText();
        boolean hintSensitive = TextInsertPolicy.hintLooksSensitive(hintCs == null ? "" : hintCs.toString());
        boolean suppressVerify = isPw || hintSensitive;
        boolean isSensitive = suppressVerify || TextInsertPolicy.containsSensitive(text);
        boolean performed = false;
        String usedMethod = "none";
        String pasteFailReason = "";
        for (String method : TextInsertPolicy.planMethods(isEditable, preferPaste)) {
            if ("set_text".equals(method)) {
                Bundle args = new Bundle();
                String merged = text;
                if (!replaceAll && TextInsertPolicy.canRewrite(suppressVerify, isEditable)) {
                    CharSequence cur = target.getText();
                    String before = (cur == null || target.isShowingHintText()) ? "" : cur.toString();
                    int s = target.getTextSelectionStart();
                    int e = target.getTextSelectionEnd();
                    if (s < 0 || e < 0 || s > before.length() || e > before.length()) {
                        s = before.length();
                        e = before.length();
                    }
                    int lo = Math.min(s, e);
                    int hi = Math.max(s, e);
                    merged = before.substring(0, lo) + text + before.substring(hi);
                }
                args.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, merged);
                if (target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)) {
                    performed = true;
                    usedMethod = "set_text";
                    break;
                }
            } else if ("paste".equals(method)) {
                PasteResult pr = performClipboardPaste(target, text, isSensitive, suppressVerify, replaceAll);
                if (pr.ok) {
                    performed = true;
                    usedMethod = "paste";
                    break;
                }
                pasteFailReason = pr.reason;
            }
        }
        boolean canVerify = !suppressVerify && target.refresh();
        CharSequence afterCs = canVerify ? target.getText() : null;
        String after = afterCs == null ? "" : afterCs.toString();
        boolean matched = canVerify && after.contains(text);
        TextInsertPolicy.InsertOutcome outcome = TextInsertPolicy.evaluatePostInsert(
                performed, canVerify, matched, suppressVerify, after, usedMethod);
        String reason = (!performed && !pasteFailReason.isEmpty()) ? pasteFailReason : outcome.reason;
        if (!performed && replaceAll && pasteFailReason.isEmpty()) {
            reason = "Focused editable target rejected replace text insertion (set_text/paste); "
                    + "refusing blind Ctrl+A/DEL on existing target. Use ui.paste_text or send key(ctrl+a) + key(DEL) explicitly.";
        }
        JSONObject out = new JSONObject()
                .put("ok", outcome.ok)
                .put("typed", performed)
                .put("committed", outcome.committed)
                .put("outcome", outcome.outcome)
                .put("stage", outcome.stage)
                .put("method", outcome.method)
                .put("verified", suppressVerify ? JSONObject.NULL : Boolean.valueOf(matched))
                .put("reason", reason);
        if (!isSensitive) {
            out.put("value", TextInsertPolicy.redactEcho(outcome.value, false));
        }
        return out;
    }

    private PasteResult performClipboardPaste(
            AccessibilityNodeInfo target,
            String text,
            boolean isSensitive,
            boolean suppressVerify,
            boolean clearFirst
    ) {
        synchronized (CLIPBOARD_LOCK) {
            boolean deviceLocked = ChaosBgUserService.isDeviceLockedSafe(this);
            boolean canRead = ChaosBgUserService.canReadClipboardOp(this);
            if (!ChaosBgUserService.canSafelyOverwriteClipboard(deviceLocked, canRead, false, true)) {
                return new PasteResult(false, ChaosBgUserService.CLIPBOARD_ACCESS_REFUSED_REASON);
            }
            ClipboardManager cm = getSystemService(ClipboardManager.class);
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
            if (!ChaosBgUserService.canSafelyOverwriteClipboard(deviceLocked, canRead, hadPrev, readOk)) {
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
                String failReason = ChaosBgUserService.performSelectAllPaste(target, text, suppressVerify, clearFirst);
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

    private static AccessibilityNodeInfo findFocusedEditableRecursive(List<AccessibilityWindowInfo> windows) {
        for (AccessibilityWindowInfo w : windows) {
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) continue;
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) continue;
            AccessibilityNodeInfo f = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (ChaosBgUserService.isEditableNode(f)) {
                return f;
            }
            AccessibilityNodeInfo walked = walkForEditableFocus(root, 0, new int[]{0});
            if (walked != null) {
                return walked;
            }
        }
        return null;
    }

    private static AccessibilityNodeInfo walkForEditableFocus(AccessibilityNodeInfo n, int depth, int[] visited) {
        if (n == null || depth > MAX_TREE_DEPTH || visited[0]++ >= MAX_TREE_SCAN) {
            return null;
        }
        if (ChaosBgUserService.isEditableNode(n) && (n.isFocused() || n.isAccessibilityFocused())) {
            return n;
        }
        int count = n.getChildCount();
        for (int i = 0; i < count; i++) {
            AccessibilityNodeInfo hit = walkForEditableFocus(n.getChild(i), depth + 1, visited);
            if (hit != null) {
                return hit;
            }
        }
        return null;
    }

    private static AccessibilityNodeInfo findNodeAt(List<AccessibilityWindowInfo> windows, int x, int y) {
        Rect r = new Rect();
        for (int i = windows.size() - 1; i >= 0; i--) {
            AccessibilityWindowInfo w = windows.get(i);
            if (w == null || w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) continue;
            AccessibilityNodeInfo root = w.getRoot();
            if (root == null) continue;
            AccessibilityNodeInfo hit = findDeepestAt(root, x, y, r, 0, new int[]{0});
            if (hit != null) {
                return hit;
            }
        }
        return null;
    }

    private static AccessibilityNodeInfo findDeepestAt(
            AccessibilityNodeInfo n, int x, int y, Rect scratch, int depth, int[] visited) {
        if (n == null || depth > MAX_TREE_DEPTH || visited[0]++ >= MAX_TREE_SCAN) return null;
        n.getBoundsInScreen(scratch);
        if (!scratch.contains(x, y)) return null;
        for (int i = n.getChildCount() - 1; i >= 0; i--) {
            AccessibilityNodeInfo hit = findDeepestAt(n.getChild(i), x, y, scratch, depth + 1, visited);
            if (hit != null) return hit;
        }
        return n;
    }

    private static AccessibilityNodeInfo findClickableAncestor(AccessibilityNodeInfo node, int maxLevels) {
        AccessibilityNodeInfo cur = node;
        for (int i = 0; i < maxLevels && cur != null; i++) {
            if (cur.isClickable() && cur.isEnabled()) {
                return cur;
            }
            cur = cur.getParent();
        }
        return null;
    }

    private boolean dispatchTap(int x, int y, long durationMs) {
        Path p = new Path();
        p.moveTo(x, y);
        GestureDescription.StrokeDescription stroke =
                new GestureDescription.StrokeDescription(p, 0L, Math.max(20L, Math.min(5000L, durationMs)));
        return dispatchGestureBlocking(new GestureDescription.Builder().addStroke(stroke).build(), durationMs + 1500L);
    }

    private boolean dispatchSwipe(int x1, int y1, int x2, int y2, long durationMs) {
        Path p = new Path();
        p.moveTo(x1, y1);
        p.lineTo(x2, y2);
        GestureDescription.StrokeDescription stroke =
                new GestureDescription.StrokeDescription(p, 0L, Math.max(50L, Math.min(5000L, durationMs)));
        return dispatchGestureBlocking(new GestureDescription.Builder().addStroke(stroke).build(), durationMs + 1500L);
    }

    private boolean dispatchGestureBlocking(GestureDescription desc, long timeoutMs) {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicBoolean completed = new AtomicBoolean(false);
        boolean started = dispatchGesture(desc, new GestureResultCallback() {
            @Override
            public void onCompleted(GestureDescription gestureDescription) {
                completed.set(true);
                latch.countDown();
            }

            @Override
            public void onCancelled(GestureDescription gestureDescription) {
                completed.set(false);
                latch.countDown();
            }
        }, null);
        if (!started) {
            return false;
        }
        try {
            latch.await(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return false;
        }
        return completed.get();
    }

    private JSONObject captureScreenshotCompat(String profileName) throws Exception {
        ScreenshotProfile profile = ScreenshotProfile.resolve(profileName);
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Bitmap> bmpRef = new AtomicReference<>();
        AtomicInteger errRef = new AtomicInteger(0);
        takeScreenshot(Display.DEFAULT_DISPLAY, SCREENSHOT_EXEC, new TakeScreenshotCallback() {
            @Override
            public void onSuccess(ScreenshotResult screenshot) {
                Bitmap hw = null;
                try {
                    hw = Bitmap.wrapHardwareBuffer(screenshot.getHardwareBuffer(), screenshot.getColorSpace());
                    if (hw != null) {
                        bmpRef.set(hw.copy(Bitmap.Config.ARGB_8888, false));
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "takeScreenshot hardware buffer copy failed: " + t.getClass().getSimpleName());
                    Bitmap leaked = bmpRef.getAndSet(null);
                    if (leaked != null && !leaked.isRecycled()) {
                        leaked.recycle();
                    }
                    errRef.compareAndSet(0, -1);
                } finally {
                    if (hw != null && !hw.isRecycled()) {
                        hw.recycle();
                    }
                    try {
                        screenshot.getHardwareBuffer().close();
                    } catch (Throwable closeErr) {
                        Log.w(TAG, "takeScreenshot HardwareBuffer close failed: " + closeErr.getClass().getSimpleName());
                    }
                    latch.countDown();
                }
            }

            @Override
            public void onFailure(int errorCode) {
                errRef.set(errorCode);
                latch.countDown();
            }
        });
        if (!latch.await(5_000L, TimeUnit.MILLISECONDS)) {
            return errJson("SCREENSHOT_TIMEOUT", "Accessibility takeScreenshot timed out.");
        }
        int err = errRef.get();
        if (err != 0) {
            if (err == ERROR_TAKE_SCREENSHOT_SECURE_WINDOW) {
                return errJson("ERROR_TAKE_SCREENSHOT_SECURE_WINDOW",
                        "Screenshot blocked by FLAG_SECURE window.");
            }
            if (err == ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT) {
                return errJson("ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT",
                        "Screenshot rate-limited; retry after interval.");
            }
            return errJson("SCREENSHOT_FAILED", "takeScreenshot failed with error code " + err);
        }
        Bitmap bmp = bmpRef.get();
        if (bmp == null) {
            return errJson("SCREENSHOT_FAILED", "takeScreenshot returned null bitmap.");
        }
        Bitmap encodedBmp = bmp;
        int w;
        int h;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try {
            int origW = bmp.getWidth();
            int origH = bmp.getHeight();
            int[] dims = profile.computeScaledDimensions(origW, origH);
            if (dims[0] != origW || dims[1] != origH) {
                encodedBmp = Bitmap.createScaledBitmap(bmp, dims[0], dims[1], true);
            }
            encodedBmp.compress(Bitmap.CompressFormat.JPEG, profile.jpegQuality, bos);
            w = encodedBmp.getWidth();
            h = encodedBmp.getHeight();
        } finally {
            if (encodedBmp != null && encodedBmp != bmp && !encodedBmp.isRecycled()) {
                encodedBmp.recycle();
            }
            if (!bmp.isRecycled()) {
                bmp.recycle();
            }
        }
        return new JSONObject()
                .put("ok", true)
                .put("backend", "accessibility_fallback")
                .put("display_id", Display.DEFAULT_DISPLAY)
                .put("profile", profile.name)
                .put("jpeg_quality", profile.jpegQuality)
                .put("width", w)
                .put("height", h)
                .put("jpeg_base64", Base64.encodeToString(bos.toByteArray(), Base64.NO_WRAP));
    }

    private JSONObject handleA11yStreamStart(JSONObject req) throws Exception {
        String viewerId = req.optString("viewer_device_id", req.optString("src_device_id", "")).trim();
        if (viewerId.isEmpty()) {
            return errJson("INVALID_VIEWER_ID", "Non-empty viewer_device_id required").put("target_fps", 0);
        }
        boolean reqCtrl = req.optBoolean("request_control", true);
        boolean peerAuthVerified = req.optBoolean("peer_stream_auth_verified", false);
        long nowMs = System.currentTimeMillis();
        if (reqCtrl && !peerAuthVerified) {
            JSONObject leaseObj = req.optJSONObject("campaign_lease");
            if (!ChaosBgUserService.hasValidStreamCampaignLease(leaseObj, nowMs)) {
                return errJson("UNLEASED_MUTATION_FORBIDDEN",
                        "stream.start with request_control=true requires valid unexpired CampaignApprovalLease or PeerStreamCapabilityCert")
                        .put("target_fps", 0);
            }
        }
        int requestedFps = req.optInt("requested_fps", 2);
        int boundedFps = Math.max(1, Math.min(A11Y_MAX_FPS, requestedFps <= 0 ? 2 : requestedFps));
        String reqWriterSpki = optNonNullString(req, "peer_stream_viewer_spki_sha256").toLowerCase(Locale.ROOT);
        synchronized (a11yStreamLock) {
            if (reqCtrl && a11yActiveWriter != null && !a11yActiveWriter.equals(viewerId)) {
                return errJson("ERR_CONTROL_LOCK_HELD", "Control lock currently held by " + a11yActiveWriter)
                        .put("target_fps", 0);
            }
            if (reqCtrl && a11yActiveWriter != null && a11yActiveWriter.equals(viewerId)
                    && !a11yActiveWriterSpki.isEmpty()
                    && !java.security.MessageDigest.isEqual(
                            a11yActiveWriterSpki.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                            reqWriterSpki.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
                return errJson("ERR_CONTROL_LOCK_HELD", "Control lock SPKI mismatch for active writer")
                        .put("target_fps", 0);
            }
            a11yStreamViewers.add(viewerId);
            if (reqCtrl) {
                a11yActiveWriter = viewerId;
                a11yActiveWriterSpki = reqWriterSpki;
            }
            a11yTargetFps = boundedFps;
            a11yFrameIntervalMs = Math.max(A11Y_MIN_FRAME_INTERVAL_MS, 1000L / Math.max(1, boundedFps));
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "stream.start")
                    .put("backend", "accessibility_fallback")
                    .put("capture_backend", "accessibility_take_screenshot")
                    .put("display_id", Display.DEFAULT_DISPLAY)
                    .put("state", "STREAMING_ZERO_BFRAME")
                    .put("target_fps", a11yTargetFps)
                    .put("viewers_count", a11yStreamViewers.size())
                    .put("active_writer_device_id", a11yActiveWriter == null ? JSONObject.NULL : a11yActiveWriter)
                    .put("generation_epoch", a11yGenerationEpoch);
        }
    }

    private JSONObject handleA11yStreamStop(JSONObject req) throws Exception {
        String viewerId = req.optString("viewer_device_id", req.optString("src_device_id", "")).trim();
        boolean takeover = req.optBoolean("takeover", false);
        boolean remoteOrigin = req.optBoolean("remote_origin", false);
        boolean localHostOrigin = req.optBoolean("local_host_origin", false) && !remoteOrigin;
        boolean peerAuthVerified = req.optBoolean("peer_stream_auth_verified", false);
        String reqWriterSpki = optNonNullString(req, "peer_stream_viewer_spki_sha256").toLowerCase(Locale.ROOT);
        synchronized (a11yStreamLock) {
            boolean spkiMatches = a11yActiveWriterSpki.isEmpty()
                    || java.security.MessageDigest.isEqual(
                            a11yActiveWriterSpki.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                            reqWriterSpki.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            boolean matchingWriter = !viewerId.isEmpty() && viewerId.equals(a11yActiveWriter)
                    && spkiMatches && (!remoteOrigin || peerAuthVerified);
            if (takeover) {
                if (!localHostOrigin && !matchingWriter) {
                    return errJson("ERR_TAKEOVER_UNAUTHORIZED", "Caller is not authorized to trigger stream takeover");
                }
                a11yGenerationEpoch++;
                a11yActiveWriter = null;
                a11yActiveWriterSpki = "";
            }
            if (!viewerId.isEmpty()) {
                a11yStreamViewers.remove(viewerId);
                if (viewerId.equals(a11yActiveWriter) && spkiMatches) {
                    a11yActiveWriter = null;
                    a11yActiveWriterSpki = "";
                }
            } else if (localHostOrigin || peerAuthVerified) {
                a11yStreamViewers.clear();
                a11yActiveWriter = null;
                a11yActiveWriterSpki = "";
            } else {
                return errJson("INVALID_VIEWER_ID", "stream.stop requires viewer_device_id or valid stream auth");
            }
            if (a11yStreamViewers.isEmpty()) {
                a11yTargetFps = 0;
            }
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "stream.stop")
                    .put("backend", "accessibility_fallback")
                    .put("display_id", Display.DEFAULT_DISPLAY)
                    .put("state", a11yStreamViewers.isEmpty() ? "IDLE_LINK_REST" : "STREAMING_ZERO_BFRAME")
                    .put("target_fps", a11yTargetFps)
                    .put("viewers_count", a11yStreamViewers.size())
                    .put("active_writer_device_id", a11yActiveWriter == null ? JSONObject.NULL : a11yActiveWriter)
                    .put("generation_epoch", a11yGenerationEpoch);
        }
    }

    private JSONObject handleA11yStreamStatus() throws Exception {
        synchronized (a11yStreamLock) {
            boolean active = !a11yStreamViewers.isEmpty();
            return new JSONObject()
                    .put("ok", true)
                    .put("cmd", "stream.status")
                    .put("backend", "accessibility_fallback")
                    .put("capture_backend", "accessibility_take_screenshot")
                    .put("display_id", Display.DEFAULT_DISPLAY)
                    .put("state", active ? "STREAMING_ZERO_BFRAME" : "IDLE_LINK_REST")
                    .put("target_fps", active ? a11yTargetFps : 0)
                    .put("viewers_count", a11yStreamViewers.size())
                    .put("active_writer_device_id", a11yActiveWriter == null ? JSONObject.NULL : a11yActiveWriter)
                    .put("generation_epoch", a11yGenerationEpoch);
        }
    }

    private JSONObject handleA11yStreamFrame(JSONObject req) throws Exception {
        boolean viewerVisible = req.optBoolean("viewer_visible", true);
        long epoch;
        int fps;
        long nowElapsed = android.os.SystemClock.elapsedRealtime();
        synchronized (a11yStreamLock) {
            epoch = a11yGenerationEpoch;
            fps = a11yTargetFps;
            if (a11yStreamViewers.isEmpty() || !viewerVisible) {
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", "stream.frame")
                        .put("backend", "accessibility_fallback")
                        .put("state", "IDLE_LINK_REST")
                        .put("target_fps", 0)
                        .put("generation_epoch", epoch);
            }
            if (a11yLastCaptureElapsedMs > 0L && (nowElapsed - a11yLastCaptureElapsedMs) < a11yFrameIntervalMs) {
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", "stream.frame")
                        .put("backend", "accessibility_fallback")
                        .put("state", "STREAMING_ZERO_BFRAME")
                        .put("target_fps", fps)
                        .put("generation_epoch", epoch)
                        .put("rate_limited_skip", true);
            }
            a11yLastCaptureElapsedMs = nowElapsed;
        }
        JSONObject shot = captureScreenshotCompat("balanced");
        if (!shot.optBoolean("ok", false)) {
            String errCode = shot.optString("error_code", "CAPTURE_ERROR");
            if ("ERROR_TAKE_SCREENSHOT_SECURE_WINDOW".equals(errCode)) {
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", "stream.frame")
                        .put("backend", "accessibility_fallback")
                        .put("state", "SECURE_SURFACE_PROTECTED")
                        .put("target_fps", 0)
                        .put("allow_blind_vault_inject", true)
                        .put("generation_epoch", epoch);
            }
            if ("ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT".equals(errCode)) {
                synchronized (a11yStreamLock) {
                    a11yFrameIntervalMs = Math.min(A11Y_MAX_FRAME_INTERVAL_MS, a11yFrameIntervalMs + 200L);
                    a11yTargetFps = Math.max(1, (int) (1000L / Math.max(1L, a11yFrameIntervalMs)));
                    fps = a11yTargetFps;
                }
                return new JSONObject()
                        .put("ok", true)
                        .put("cmd", "stream.frame")
                        .put("backend", "accessibility_fallback")
                        .put("state", "STREAMING_ZERO_BFRAME")
                        .put("target_fps", fps)
                        .put("generation_epoch", epoch)
                        .put("rate_limited_skip", true);
            }
            shot.put("cmd", "stream.frame");
            shot.put("state", "CAPTURE_ERROR");
            shot.put("target_fps", 0);
            shot.put("generation_epoch", epoch);
            return shot;
        }
        synchronized (a11yStreamLock) {
            if (a11yFrameIntervalMs > A11Y_MIN_FRAME_INTERVAL_MS) {
                a11yFrameIntervalMs = Math.max(A11Y_MIN_FRAME_INTERVAL_MS, a11yFrameIntervalMs - 50L);
                a11yTargetFps = Math.max(1, Math.min(A11Y_MAX_FPS, (int) (1000L / Math.max(1L, a11yFrameIntervalMs))));
            }
            fps = a11yTargetFps;
        }
        shot.put("cmd", "stream.frame");
        shot.put("state", "STREAMING_ZERO_BFRAME");
        shot.put("capture_backend", "accessibility_take_screenshot");
        shot.put("target_fps", fps);
        shot.put("generation_epoch", epoch);
        shot.put("sent_at_ms", System.currentTimeMillis());
        return shot;
    }

    private JSONObject handleA11yStreamInput(JSONObject req, List<AccessibilityWindowInfo> windows) throws Exception {
        boolean peerAuthVerified = req.optBoolean("peer_stream_auth_verified", false);
        long nowMs = System.currentTimeMillis();
        if (!peerAuthVerified && !ChaosBgUserService.hasValidStreamCampaignLease(req.optJSONObject("campaign_lease"), nowMs)) {
            return errJson("UNLEASED_MUTATION_FORBIDDEN",
                    "stream.input requires valid unexpired CampaignApprovalLease or PeerStreamCapabilityCert");
        }
        String senderId = req.optString("sender_device_id", req.optString("src_device_id", "")).trim();
        long evEpoch = req.optLong("generation_epoch", -1L);
        String reqWriterSpki = optNonNullString(req, "peer_stream_viewer_spki_sha256").toLowerCase(Locale.ROOT);
        synchronized (a11yStreamLock) {
            if (senderId.isEmpty() || a11yActiveWriter == null || !a11yActiveWriter.equals(senderId)) {
                return errJson("ERR_NOT_ACTIVE_CONTROL_WRITER", "Sender does not hold active control writer lock");
            }
            if (!a11yActiveWriterSpki.isEmpty()
                    && !java.security.MessageDigest.isEqual(
                            a11yActiveWriterSpki.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                            reqWriterSpki.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
                return errJson("ERR_NOT_ACTIVE_CONTROL_WRITER", "Sender SPKI does not match active control writer binding");
            }
            if (evEpoch != a11yGenerationEpoch) {
                return errJson("USER_TAKEOVER_EPOCH_REVOKED", "Input generation_epoch revoked by local takeover");
            }
        }
        String action = req.optString("action", "tap").trim().toLowerCase(Locale.ROOT);
        JSONObject res;
        if ("text".equals(action) || "type".equals(action)) {
            res = performTextInsert(windows, req.optString("text", ""), req.optBoolean("replace_existing", false), false);
        } else if ("key".equals(action) || "hotkey".equals(action) || "back".equals(action) || "home".equals(action)
                || "recents".equals(action) || "notifications".equals(action)
                || "power".equals(action) || "screenshot".equals(action)) {
            boolean hasModifiers = req.optBoolean("ctrl", false)
                    || req.optBoolean("alt", false)
                    || req.optBoolean("shift", false)
                    || req.optBoolean("super", false)
                    || req.optBoolean("meta", false)
                    || (req.optJSONArray("modifiers") != null && req.optJSONArray("modifiers").length() > 0)
                    || (req.opt("modifiers") instanceof String && !req.optString("modifiers", "").trim().isEmpty());
            if (hasModifiers) {
                return errJson("UNSUPPORTED_A11Y_KEY",
                        "Modified hotkeys require Shizuku uid-2000 input backend; unsupported in accessibility fallback.");
            }
            String kc = ("key".equals(action) || "hotkey".equals(action))
                    ? optNonNullString(req, "keycode").toUpperCase(Locale.ROOT)
                    : action.toUpperCase(Locale.ROOT);
            if (kc.isEmpty()) {
                kc = optNonNullString(req, "key").toUpperCase(Locale.ROOT);
            }
            if ("24".equals(kc) || "VOLUME_UP".equals(kc) || "25".equals(kc) || "VOLUME_DOWN".equals(kc)) {
                android.media.AudioManager am = (android.media.AudioManager) getSystemService(android.content.Context.AUDIO_SERVICE);
                if (am != null) {
                    int dir = ("24".equals(kc) || "VOLUME_UP".equals(kc))
                            ? android.media.AudioManager.ADJUST_RAISE
                            : android.media.AudioManager.ADJUST_LOWER;
                    am.adjustVolume(dir, android.media.AudioManager.FLAG_SHOW_UI);
                    res = new JSONObject().put("ok", true).put("keycode", kc);
                } else {
                    return errJson("UNSUPPORTED_A11Y_KEY", "AudioManager unavailable for volume key: " + kc);
                }
            } else {
                int globalAction = mapGlobalAction(kc);
                if (globalAction < 0) {
                    return errJson("UNSUPPORTED_A11Y_KEY", "Keycode unsupported in accessibility fallback: " + kc);
                }
                res = new JSONObject().put("ok", performGlobalAction(globalAction)).put("keycode", kc);
            }
        } else {
            double nx = req.optDouble("norm_x", Double.NaN);
            double ny = req.optDouble("norm_y", Double.NaN);
            if (Double.isNaN(nx) || Double.isNaN(ny) || nx < 0.0 || nx > 1.0 || ny < 0.0 || ny > 1.0) {
                return errJson("ERR_OUT_OF_BOUNDS_COORDS", "Normalized coordinates must be finite floats in [0.0, 1.0]");
            }
            android.util.DisplayMetrics dm = getResources() == null ? null : getResources().getDisplayMetrics();
            int dispW = dm != null && dm.widthPixels > 0 ? dm.widthPixels : 1080;
            int dispH = dm != null && dm.heightPixels > 0 ? dm.heightPixels : 2400;
            int px = (int) Math.round(nx * Math.max(1, dispW - 1));
            int py = (int) Math.round(ny * Math.max(1, dispH - 1));
            if ("tap".equals(action) || "click".equals(action)) {
                res = new JSONObject().put("ok", dispatchTap(px, py, 50L));
            } else if ("double_click".equals(action) || "double_tap".equals(action)) {
                boolean ok = dispatchTap(px, py, 50L) && sleepQuiet(70L) && dispatchTap(px, py, 50L);
                res = new JSONObject().put("ok", ok);
            } else if ("long_press".equals(action) || "right_click".equals(action)) {
                long lpMs = Math.max(100L, Math.min(5_000L, req.optLong("long_press_ms", 650L)));
                res = new JSONObject().put("ok", dispatchTap(px, py, lpMs));
            } else if ("move".equals(action) || "middle_click".equals(action)) {
                res = new JSONObject().put("ok", true);
            } else if ("drag".equals(action) || "swipe".equals(action)) {
                double nx2 = req.optDouble("end_norm_x", req.optDouble("norm_x2", req.optDouble("to_norm_x", Double.NaN)));
                double ny2 = req.optDouble("end_norm_y", req.optDouble("norm_y2", req.optDouble("to_norm_y", Double.NaN)));
                if (Double.isNaN(nx2) || Double.isNaN(ny2) || nx2 < 0.0 || nx2 > 1.0 || ny2 < 0.0 || ny2 > 1.0) {
                    return errJson("ERR_OUT_OF_BOUNDS_COORDS", "drag/swipe requires finite end coordinates in [0.0, 1.0]");
                }
                int px2 = (int) Math.round(nx2 * Math.max(1, dispW - 1));
                int py2 = (int) Math.round(ny2 * Math.max(1, dispH - 1));
                long dur = Math.max(50L, Math.min(3_000L, req.optLong("duration_ms", 260L)));
                res = new JSONObject().put("ok", dispatchSwipe(px, py, px2, py2, dur));
            } else if ("scroll".equals(action)) {
                double dx = req.optDouble("delta_x", 0.0);
                double dy = req.optDouble("delta_y", 0.0);
                if (!Double.isFinite(dx) || !Double.isFinite(dy)) {
                    return errJson("ERR_OUT_OF_BOUNDS_COORDS", "scroll delta_x/delta_y must be finite");
                }
                int sx2 = Math.max(0, Math.min(dispW - 1, (int) Math.round(px - dx)));
                int sy2 = Math.max(0, Math.min(dispH - 1, (int) Math.round(py - dy)));
                if (sx2 == px && sy2 == py) {
                    int step = Math.max(120, dispH / 5);
                    sy2 = dy >= 0 ? Math.max(0, py - step) : Math.min(dispH - 1, py + step);
                }
                res = new JSONObject().put("ok", dispatchSwipe(px, py, sx2, sy2, 240L));
            } else {
                return errJson("ERR_UNSUPPORTED_INPUT_ACTION", "Unsupported stream.input action: " + action);
            }
            res.put("px", px).put("py", py);
        }
        res.put("cmd", "stream.input");
        res.put("action", action);
        res.put("accepted", res.optBoolean("ok", false));
        res.put("backend", "accessibility_fallback");
        res.put("display_id", Display.DEFAULT_DISPLAY);
        res.put("generation_epoch", evEpoch);
        return res;
    }

    private static int mapGlobalAction(String kc) {
        switch (kc) {
            case "BACK":
            case "KEYCODE_BACK":
            case "4":
                return GLOBAL_ACTION_BACK;
            case "HOME":
            case "KEYCODE_HOME":
            case "3":
                return GLOBAL_ACTION_HOME;
            case "RECENTS":
            case "APP_SWITCH":
            case "KEYCODE_APP_SWITCH":
            case "187":
                return GLOBAL_ACTION_RECENTS;
            case "NOTIFICATIONS":
                return GLOBAL_ACTION_NOTIFICATIONS;
            case "POWER":
            case "POWER_DIALOG":
                return GLOBAL_ACTION_POWER_DIALOG;
            case "LOCK":
            case "LOCK_SCREEN":
                return GLOBAL_ACTION_LOCK_SCREEN;
            case "SCREENSHOT":
            case "TAKE_SCREENSHOT":
                return GLOBAL_ACTION_TAKE_SCREENSHOT;
            default:
                return -1;
        }
    }

    private static boolean sleepQuiet(long ms) {
        try {
            Thread.sleep(ms);
            return true;
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return false;
        }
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

    private static JSONObject errJson(String code, String msg) {
        try {
            return new JSONObject().put("ok", false).put("error_code", code).put("error", msg);
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    static Collection<String> sanitizeVisiblePackages(Collection<String> raw) {
        if (raw == null) return new ArrayList<>();
        List<String> out = new ArrayList<>();
        for (String p : raw) {
            if (p != null && !p.trim().isEmpty()) {
                out.add(p.trim());
            }
        }
        return out;
    }
}
