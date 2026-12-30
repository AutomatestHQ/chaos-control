package org.automatest.chaoscontrol;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Pure-JDK-17 `shaft-mcp` v3 Mobile Action Adapter & Password-Node Scrubber for ChaosControl v4.0.1.
 *
 * Zero `android.*` or `org.json.*` compile-time dependencies so this class compiles and runs
 * identically under pure JDK 17 (`javac --release 17`) and inside Android API 31-35+ APKs.
 *
 * Key responsibilities:
 *   1. Maps canonical `shaft-mcp` v3 actions (`session.open`, `session.close`, `app.launch`,
 *      `app.deeplink`, `ui.wait_ms`, `ui.wait_idle`, `ui.tree`, `ui.tap`, `ui.swipe`, `ui.type`,
 *      `ui.replace_text`, `ui.key`, `ui.screenshot`) to privileged Shizuku VirtualDisplay RPCs.
 *   2. Eliminates `EditText` draft splicing via atomic full-text replacement (`ui.replace_text` ->
 *      `ACTION_SET_TEXT` with `replace_existing=true`, `clear_first=true`), guaranteeing the target
 *      field receives the exact replacement string with zero residual draft concatenation.
 *   3. Rejects desktop-only commands (`browser.*`, `desktop.*`, `cli.exec_scoped`) fail-closed on
 *      Android (`SLOT_CMD_FORBIDDEN`).
 *   4. Strips `text`, `value`, `hint`, and `desc` fields on any accessibility node with
 *      `password=true` (`redactSensitiveNodes`) before tree telemetry leaves the device.
 */
public final class ShaftMcpMobileAdapter {

    public static final Set<String> DESKTOP_ONLY_COMMANDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "browser.open",
                    "browser.tabs",
                    "browser.navigate",
                    "browser.dom",
                    "browser.act",
                    "browser.upload_file",
                    "browser.wait_for",
                    "browser.screenshot",
                    "browser.storage_save",
                    "browser.storage_load",
                    "browser.trace_start",
                    "browser.trace_stop",
                    "browser.close",
                    "desktop.window_list",
                    "desktop.focus_window",
                    "desktop.act_background",
                    "desktop.guide_annotate",
                    "desktop.readiness",
                    "desktop.observe",
                    "desktop.act",
                    "desktop.gpu_readiness",
                    "desktop.reconcile_fingerprint",
                    "desktop.capture_look",
                    "desktop.capture_status",
                    "desktop.capture_start",
                    "desktop.capture_mark",
                    "desktop.capture_stop",
                    "desktop.capture_trim",
                    "desktop.nle_batch",
                    "codegraph.explore",
                    "overlay.annotate",
                    "cli.exec_scoped",
                    "memfs.recompile",
                    "otel.loop_halt",
                    "subordinate.cancel",
                    "vault.enter_pin",
                    "vault.fill",
                    "workspace.shadow_restore",
                    "shaft.list_toolsets",
                    "shaft.find_tools",
                    "shaft.describe_tool",
                    "shaft.call_tool",
                    "github.repo_metadata",
                    "github.issue_batch",
                    "mirror.start",
                    "mirror.stop",
                    "mirror.status",
                    "mirror.frame",
                    "mirror.input",
                    "terminal.launch_headed",
                    "terminal.send",
                    "terminal.capture",
                    "terminal.state",
                    "terminal.close"
            ))
    );

    public static final int MAX_PASTE_TEXT_LENGTH = 131_072;
    public static final int MAX_CLIPBOARD_TEXT_LENGTH = 131_072;
    public static final int MAX_KEY_REPEAT = 64;
    public static final int MAX_KEY_SEQUENCE_STEPS = 16;

    public static final Set<String> ALLOWED_KEY_MODIFIERS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("CTRL", "SHIFT", "ALT", "META"))
    );

    public static final Set<String> ALLOWED_CHROME_ACTIONS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "reload",
                    "tab_switcher",
                    "menu",
                    "focus_url_bar",
                    "desktop_site_status",
                    "desktop_site_toggle",
                    "desktop_site_enable",
                    "desktop_site_disable"
            ))
    );

    public static final Set<String> MOBILE_ALLOWED_V3_COMMANDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "ping",
                    "start_bg",
                    "stop_bg",
                    "launch",
                    "deeplink",
                    "wait_ms",
                    "tree",
                    "tap",
                    "swipe",
                    "type",
                    "key",
                    "screenshot",
                    "clipboard.set",
                    "session.open",
                    "session.close",
                    "app.launch",
                    "app.deeplink",
                    "ui.wait_ms",
                    "ui.wait_idle",
                    "ui.tree",
                    "ui.tap",
                    "ui.double_tap",
                    "ui.long_press",
                    "ui.drag",
                    "ui.swipe",
                    "ui.type",
                    "ui.replace_text",
                    "ui.paste_text",
                    "ui.key",
                    "ui.screenshot",
                    "ui.assert_header",
                    "ui.scroll_until_visible",
                    "ui.if_present_tap",
                    "ui.wait_tree_settle",
                    "ui.observe_state",
                    "ui.rehydrate_observation",
                    "guide.annotate",
                    "guide.clear",
                    "device.capabilities",
                    "device.guide",
                    "stream.start",
                    "stream.stop",
                    "stream.status",
                    "stream.frame",
                    "stream.input",
                    "vr.copilot.status",
                    "vr.copilot.pause",
                    "vr.copilot.rest_sanctuary"
            ))
    );

    private ShaftMcpMobileAdapter() {}

    public static String mobileCommandHint(String cmd) {
        return MobileCommandHints.mobileCommandHint(cmd);
    }

    private static String extractTrimmedNonEmpty(Map<String, Object> map, String field) {
        if (map == null) {
            return "";
        }
        Object val = map.get(field);
        if (val == null) {
            return "";
        }
        if (val instanceof String) {
            return ((String) val).trim();
        }
        if (val instanceof Number) {
            Long parsed = SwipeValidator.parseStrictIntegralLongOrNull(val, false);
            if (parsed != null) {
                return String.valueOf(parsed);
            }
            throw new SecurityException("PAYLOAD_INVALID: key '" + field + "' must be a string or integer");
        }
        throw new SecurityException("PAYLOAD_INVALID: key '" + field + "' must be a string or integer");
    }

    public static String classifyA11yFallbackException(Throwable t) {
        if (t instanceof SecurityException) {
            return "A11Y_SECURITY_EXCEPTION";
        }
        if (t instanceof IllegalStateException) {
            return "A11Y_ILLEGAL_STATE";
        }
        if (t instanceof NullPointerException) {
            return "A11Y_NULL_POINTER";
        }
        return "A11Y_RUNTIME_ERROR";
    }

    public static void assertBlockHosts(Object raw) {
        if (raw == null) {
            return;
        }
        if (!(raw instanceof List)) {
            throw new SecurityException("BLOCK_HOSTS_INVALID: block_hosts must be an array");
        }
        for (Object item : (List<?>) raw) {
            String host = item == null ? "" : String.valueOf(item).trim().toLowerCase(Locale.ROOT);
            if (host.isEmpty() || host.contains("/") || host.contains(" ")) {
                throw new SecurityException("BLOCK_HOSTS_INVALID: block_hosts entries must be hostnames");
            }
        }
    }

    public static boolean hostBlocked(String host, Object rawBlockHosts) {
        if (host == null || rawBlockHosts == null || !(rawBlockHosts instanceof List)) {
            return false;
        }
        String needle = host.trim().toLowerCase(Locale.ROOT);
        for (Object item : (List<?>) rawBlockHosts) {
            if (needle.equals(String.valueOf(item).trim().toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    public static void assertSecretOriginAllowed(Object origin, Object allowed) {
        if (allowed == null) {
            return;
        }
        if (!(allowed instanceof List) || ((List<?>) allowed).isEmpty()) {
            throw new SecurityException("CROSS_ORIGIN_SECRET_FORBIDDEN: allowed_sut_origins required");
        }
        String got = origin == null ? "" : String.valueOf(origin).trim().toLowerCase(Locale.ROOT);
        for (Object item : (List<?>) allowed) {
            if (got.equals(String.valueOf(item).trim().toLowerCase(Locale.ROOT))) {
                return;
            }
        }
        throw new SecurityException("CROSS_ORIGIN_SECRET_FORBIDDEN: secret entry outside allowed_sut_origins");
    }

    /**
     * Normalize a `shaft-mcp` v3 (or legacy v2) mobile step JSON into a Shizuku VirtualDisplay RPC JSON.
     */
    @SuppressWarnings("unchecked")
    public static String normalizeStepJson(String rawStepJson) {
        Object parsed = MiniJson.parse(rawStepJson);
        if (!(parsed instanceof Map)) {
            throw new SecurityException("CWE78_CMD_REJECTED: step payload must be a JSON object");
        }
        Map<String, Object> normalized = normalizeStepMap((Map<String, Object>) parsed);
        return MiniJson.stringify(normalized, false);
    }

    /**
     * Evaluate owner policy for live Display-0 ("foreground") attachment.
     * Returns an error code when blocked, or {@code null} when allowed.
     */
    static String evaluateForegroundAttachPolicy(
            String executionSurface,
            boolean allowMainDisplay,
            boolean blockedAppVisible
    ) {
        String normalizedSurface = executionSurface == null
                ? ""
                : executionSurface.trim().toLowerCase(Locale.ROOT);
        if ("foreground".equals(normalizedSurface)) {
            if (!allowMainDisplay) {
                return "MAIN_DISPLAY_DISALLOWED";
            }
            if (blockedAppVisible) {
                return "BLOCKED_APP_VISIBLE";
            }
        }
        return null;
    }

    public static Map<String, Object> normalizeStepMap(Map<String, Object> step) {
        if (step == null) {
            throw new SecurityException("CWE78_CMD_REJECTED: null step");
        }
        Object rawCmd = step.get("cmd");
        String cmd = rawCmd == null ? "" : String.valueOf(rawCmd).trim().toLowerCase(Locale.ROOT);
        if (cmd.isEmpty()) {
            throw new SecurityException("CWE78_CMD_REJECTED: missing 'cmd'");
        }
        if (DESKTOP_ONLY_COMMANDS.contains(cmd)
                || cmd.startsWith("browser.")
                || cmd.startsWith("desktop.")
                || cmd.startsWith("cli.")
                || cmd.startsWith("shaft.")
                || cmd.startsWith("codegraph.")
                || cmd.startsWith("overlay.")) {
            throw new SecurityException("SLOT_CMD_FORBIDDEN: desktop-only command '" + cmd + "' rejected on mobile");
        }
        if (!MOBILE_ALLOWED_V3_COMMANDS.contains(cmd)) {
            String hint = mobileCommandHint(cmd);
            String suffix = hint.isEmpty() ? "" : ". Hint: " + hint;
            throw new SecurityException("CWE78_CMD_REJECTED: disallowed mobile command '" + cmd + "'" + suffix);
        }

        assertBlockHosts(step.get("block_hosts"));
        if (Boolean.TRUE.equals(step.get("secret_entry")) || "ui.type".equals(cmd) || "type".equals(cmd)) {
            assertSecretOriginAllowed(step.get("origin"), step.get("allowed_sut_origins"));
        }
        Map<String, Object> out = new LinkedHashMap<>(step);
        switch (cmd) {
            case "session.open":
                out.put("cmd", "start_bg");
                if (!out.containsKey("screen")) {
                    out.put("screen", "background");
                }
                break;

            case "session.close":
                out.put("cmd", "stop_bg");
                break;

            case "app.launch":
                out.put("cmd", "launch");
                if (!out.containsKey("package") && out.containsKey("app_id")) {
                    out.put("package", String.valueOf(out.get("app_id")).trim());
                }
                break;

            case "app.deeplink":
            case "deeplink":
                out.put("cmd", "deeplink");
                if (!out.containsKey("uri") && out.containsKey("url")) {
                    out.put("uri", String.valueOf(out.get("url")).trim());
                }
                for (String bKey : new String[]{"reuse_active_tab", "in_tab", "in_tab_address_bar", "reload"}) {
                    if (out.containsKey(bKey) && !(out.get(bKey) instanceof Boolean)) {
                        throw new SecurityException("PAYLOAD_INVALID: deeplink '" + bKey + "' must be boolean");
                    }
                }
                if (Boolean.TRUE.equals(out.get("in_tab"))) {
                    out.put("reuse_active_tab", Boolean.TRUE);
                }
                if (out.containsKey("chrome_action") && out.get("chrome_action") != null) {
                    if (!(out.get("chrome_action") instanceof String)) {
                        throw new SecurityException("PAYLOAD_INVALID: deeplink 'chrome_action' must be string");
                    }
                    String act = ((String) out.get("chrome_action")).trim().toLowerCase(Locale.ROOT);
                    if (!act.isEmpty() && !ALLOWED_CHROME_ACTIONS.contains(act)) {
                        throw new SecurityException("PAYLOAD_INVALID: unsupported chrome_action '" + act + "'");
                    }
                    if (!act.isEmpty()) {
                        out.put("chrome_action", act);
                    }
                }
                break;

            case "ui.wait_ms":
                out.put("cmd", "wait_ms");
                if (!out.containsKey("ms")) {
                    out.put("ms", 500L);
                }
                break;

            case "ui.wait_idle": {
                long timeoutMs = toLong(out.get("timeout_ms"), 1500L);
                long boundedWait = Math.max(50L, Math.min(5000L, timeoutMs));
                out.put("cmd", "wait_ms");
                out.put("ms", boundedWait);
                out.put("quiescence_mode", "a11y_idle");
                break;
            }

            case "ui.tree":
                out.put("cmd", "tree");
                if (!out.containsKey("max_nodes")) {
                    out.put("max_nodes", 80L);
                }
                break;

            case "tap":
            case "ui.tap":
                out.put("cmd", "tap");
                for (String bKey : new String[]{"inset_safe", "toolbar_safe"}) {
                    if (out.containsKey(bKey) && !(out.get(bKey) instanceof Boolean)) {
                        throw new SecurityException("PAYLOAD_INVALID: tap '" + bKey + "' must be boolean");
                    }
                }
                if (Boolean.TRUE.equals(out.get("toolbar_safe"))) {
                    out.put("inset_safe", Boolean.TRUE);
                }
                if ((!out.containsKey("x") || !out.containsKey("y")) && out.get("bounds") instanceof List) {
                    List<?> b = (List<?>) out.get("bounds");
                    if (b.size() == 4) {
                        long l = toLong(b.get(0), 0L);
                        long t = toLong(b.get(1), 0L);
                        long r = toLong(b.get(2), 0L);
                        long bot = toLong(b.get(3), 0L);
                        out.put("x", (l + r) / 2L);
                        out.put("y", (t + bot) / 2L);
                    }
                }
                break;

            case "ui.swipe":
                out.put("cmd", "swipe");
                break;

            case "ui.drag": {
                boolean hasPair = out.containsKey("x1") && out.containsKey("y1")
                        && out.containsKey("x2") && out.containsKey("y2");
                if (!hasPair) {
                    throw new SecurityException("PAYLOAD_INVALID: ui.drag requires x1, y1, x2, y2");
                }
                String coordSpace = "px";
                if (out.containsKey("coord_space") && out.get("coord_space") != null) {
                    Object rawCs = out.get("coord_space");
                    if (!(rawCs instanceof String)) {
                        throw new SecurityException("PAYLOAD_INVALID: ui.drag coord_space must be a string");
                    }
                    String csNorm = ((String) rawCs).trim().toLowerCase(Locale.ROOT);
                    if (!csNorm.isEmpty()) {
                        if (!"px".equals(csNorm) && !"dp".equals(csNorm) && !"norm1000".equals(csNorm)) {
                            throw new SecurityException("PAYLOAD_INVALID: unsupported coord_space '" + rawCs + "'");
                        }
                        coordSpace = csNorm;
                    }
                    out.put("coord_space", coordSpace);
                }
                double[] coords = new double[4];
                String[] keys = new String[]{"x1", "y1", "x2", "y2"};
                for (int i = 0; i < keys.length; i++) {
                    String k = keys[i];
                    Object raw = out.get(k);
                    Double v = SwipeValidator.parseFiniteDoubleOrNull(raw);
                    if (v == null || v < 0.0 || v >= 0x1.0p63) {
                        throw new SecurityException("PAYLOAD_INVALID: ui.drag '" + k + "' must be a non-negative finite number");
                    }
                    if ("norm1000".equals(coordSpace) && v > 1000.0) {
                        throw new SecurityException("PAYLOAD_INVALID: ui.drag '" + k + "' out of norm1000 range [0, 1000]");
                    }
                    coords[i] = v;
                    if ("px".equals(coordSpace)) {
                        out.put(k, parseExactPxCoord(raw, v, k));
                    } else {
                        out.put(k, v);
                    }
                }
                if (!out.containsKey("duration_ms")) {
                    out.put("duration_ms", 300L);
                }
                Long dragDur = SwipeValidator.parseStrictIntegralLongOrNull(out.get("duration_ms"), false);
                if (dragDur == null || dragDur < SwipeValidator.MIN_SCROLL_SWIPE_DURATION_MS || dragDur > 5000L) {
                    throw new SecurityException("PAYLOAD_INVALID: ui.drag duration_ms must be an integer in [180, 5000]");
                }
                if ("px".equals(coordSpace)) {
                    String dragErr = SwipeValidator.validateReadOnlySwipe(out, "ui.drag");
                    if (dragErr != null) {
                        throw new SecurityException("PAYLOAD_INVALID: " + dragErr);
                    }
                } else if (Double.compare(coords[0], coords[2]) == 0 && Double.compare(coords[1], coords[3]) == 0) {
                    throw new SecurityException("PAYLOAD_INVALID: short/zero-delta swipe rejected in ui.drag");
                }
                out.put("cmd", "swipe");
                out.put("duration_ms", dragDur);
                out.put("gesture", "drag");
                break;
            }

            case "ui.double_tap": {
                resolveTapCoordsOrThrow(out, "ui.double_tap");
                out.put("cmd", "tap");
                out.put("double", Boolean.TRUE);
                out.put("long_press_ms", 0L);
                break;
            }

            case "ui.long_press": {
                resolveTapCoordsOrThrow(out, "ui.long_press");
                Object rawMs = out.containsKey("long_press_ms")
                        ? out.get("long_press_ms")
                        : (out.containsKey("duration_ms") ? out.get("duration_ms") : Long.valueOf(500L));
                Long pressMs = SwipeValidator.parseStrictIntegralLongOrNull(rawMs, false);
                if (pressMs == null || pressMs < 100L || pressMs > 5000L) {
                    throw new SecurityException("PAYLOAD_INVALID: ui.long_press duration must be an integer in [100, 5000] ms");
                }
                out.put("cmd", "tap");
                out.put("double", Boolean.FALSE);
                out.put("long_press_ms", pressMs);
                break;
            }

            case "ui.type":
                out.put("cmd", "type");
                out.put("replace_existing", Boolean.FALSE);
                break;

            case "ui.replace_text": {
                if (!out.containsKey("text")) {
                    throw new SecurityException("PAYLOAD_INVALID: ui.replace_text requires 'text'");
                }
                String fullText = out.get("text") == null ? "" : String.valueOf(out.get("text"));
                out.put("cmd", "type");
                out.put("text", fullText);
                out.put("replace_existing", Boolean.TRUE);
                out.put("clear_first", Boolean.TRUE);
                out.put("action", "ACTION_SET_TEXT");
                break;
            }

            case "clipboard.set": {
                if (!out.containsKey("text") || !(out.get("text") instanceof String)) {
                    throw new SecurityException("PAYLOAD_INVALID: clipboard.set requires string 'text'");
                }
                String clipText = (String) out.get("text");
                if (clipText.length() > MAX_CLIPBOARD_TEXT_LENGTH) {
                    throw new SecurityException(
                            "PAYLOAD_INVALID: clipboard.set 'text' exceeds max length " + MAX_CLIPBOARD_TEXT_LENGTH);
                }
                if (out.containsKey("sensitive") && !(out.get("sensitive") instanceof Boolean)) {
                    throw new SecurityException("PAYLOAD_INVALID: clipboard.set 'sensitive' must be boolean");
                }
                if (out.containsKey("verify") && !(out.get("verify") instanceof Boolean)) {
                    throw new SecurityException("PAYLOAD_INVALID: clipboard.set 'verify' must be boolean");
                }
                validateOptionalSha256(out.get("expected_sha256"), "clipboard.set");
                out.put("cmd", "clipboard.set");
                out.put("text", clipText);
                break;
            }

            case "ui.paste_text": {
                if (!out.containsKey("text") || !(out.get("text") instanceof String)) {
                    throw new SecurityException("PAYLOAD_INVALID: ui.paste_text requires string 'text'");
                }
                String pasteText = (String) out.get("text");
                if (pasteText.length() > MAX_PASTE_TEXT_LENGTH) {
                    throw new SecurityException(
                            "PAYLOAD_INVALID: ui.paste_text 'text' exceeds max length " + MAX_PASTE_TEXT_LENGTH);
                }
                for (String bKey : new String[]{
                        "replace_existing", "clear_first", "select_all_and_paste",
                        "select_all", "fallback_key_paste", "preserve_clipboard"
                }) {
                    if (out.containsKey(bKey) && !(out.get(bKey) instanceof Boolean)) {
                        throw new SecurityException("PAYLOAD_INVALID: ui.paste_text '" + bKey + "' must be boolean");
                    }
                }
                validateOptionalSha256(out.get("expected_sha256"), "ui.paste_text");
                out.put("cmd", "ui.paste_text");
                out.put("text", pasteText);
                if (!out.containsKey("fallback_key_paste")) {
                    out.put("fallback_key_paste", Boolean.TRUE);
                }
                if (Boolean.TRUE.equals(out.get("select_all_and_paste"))
                        || Boolean.TRUE.equals(out.get("select_all"))
                        || Boolean.TRUE.equals(out.get("replace_existing"))) {
                    out.put("replace_existing", Boolean.TRUE);
                    out.put("clear_first", Boolean.TRUE);
                    out.put("select_all", Boolean.TRUE);
                }
                break;
            }

            case "key":
            case "ui.key": {
                String screen = String.valueOf(out.getOrDefault("screen", "background")).trim().toLowerCase(Locale.ROOT);
                normalizeAndValidateKeyStep(out, screen);
                out.put("cmd", "key");
                break;
            }

            case "ui.screenshot":
                out.put("cmd", "screenshot");
                break;

            case "ui.assert_header":
            case "ui.scroll_until_visible":
            case "ui.if_present_tap":
            case "ui.wait_tree_settle":
            case "ui.observe_state":
            case "ui.rehydrate_observation":
                out.put("cmd", cmd);
                if (!out.containsKey("execution_surface")) {
                    out.put("execution_surface", "background");
                }
                break;

            case "guide.annotate":
            case "guide.clear":
                out.put("cmd", cmd);
                out.put("execution_surface", "guide");
                break;

            case "device.capabilities":
            case "device.guide":
                out.put("cmd", cmd);
                break;

            default:
                // Already a valid v2 base command
                break;
        }
        if (!"guide.annotate".equals(cmd) && !"guide.clear".equals(cmd)) {
            Object rawSurface = out.get("execution_surface");
            if (rawSurface instanceof String) {
                String normalizedSurface = ((String) rawSurface).trim().toLowerCase(Locale.ROOT);
                if ("foreground".equals(normalizedSurface)) {
                    out.put("execution_surface", "foreground");
                }
            }
        }
        return out;
    }

    private static void validateOptionalSha256(Object rawSha, String cmdName) {
        if (rawSha == null) {
            return;
        }
        if (!(rawSha instanceof String)) {
            throw new SecurityException("PAYLOAD_INVALID: " + cmdName + " 'expected_sha256' must be 64-char hex string");
        }
        String s = ((String) rawSha).trim().toLowerCase(Locale.ROOT);
        if (s.length() != 64) {
            throw new SecurityException("PAYLOAD_INVALID: " + cmdName + " 'expected_sha256' must be 64-char hex string");
        }
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                throw new SecurityException("PAYLOAD_INVALID: " + cmdName + " 'expected_sha256' must be 64-char hex string");
            }
        }
    }

    private static List<String> normalizeKeyModifiers(Object rawMods) {
        if (rawMods == null) {
            return Collections.emptyList();
        }
        List<String> tokens = new ArrayList<>();
        if (rawMods instanceof String) {
            String s = ((String) rawMods).trim();
            if (!s.isEmpty()) {
                for (String part : s.split("[,+\\s]+")) {
                    if (!part.trim().isEmpty()) {
                        tokens.add(part.trim());
                    }
                }
            }
        } else if (rawMods instanceof List) {
            for (Object item : (List<?>) rawMods) {
                if (!(item instanceof String)) {
                    throw new SecurityException("PAYLOAD_INVALID: key modifiers must be strings");
                }
                String t = ((String) item).trim();
                if (!t.isEmpty()) {
                    tokens.add(t);
                }
            }
        } else {
            throw new SecurityException("PAYLOAD_INVALID: key modifiers must be a string or array of strings");
        }
        List<String> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String tok : tokens) {
            String up = tok.toUpperCase(Locale.ROOT);
            if ("CONTROL".equals(up)) {
                up = "CTRL";
            }
            if (!ALLOWED_KEY_MODIFIERS.contains(up)) {
                throw new SecurityException("PAYLOAD_INVALID: unsupported key modifier '" + tok + "'");
            }
            if (seen.add(up)) {
                out.add(up);
            }
        }
        return out;
    }

    private static String canonicalizeKeyToken(String kc) {
        String clean = kc == null ? "" : kc.trim().toUpperCase(Locale.ROOT);
        if (clean.startsWith("KEYCODE_")) {
            clean = clean.substring("KEYCODE_".length());
        }
        if (clean.matches("^\\d{1,4}$")) {
            return String.valueOf(Integer.parseInt(clean));
        }
        return clean;
    }

    private static void checkNotBgHome(String kc, String screen) {
        String canon = canonicalizeKeyToken(kc);
        if (!"main".equals(screen) && ("HOME".equals(canon) || "3".equals(canon))) {
            throw new SecurityException("HOME_FORBIDDEN_ON_BG_DISPLAY: use app.launch instead of HOME");
        }
    }

    @SuppressWarnings("unchecked")
    private static void normalizeAndValidateKeyStep(Map<String, Object> out, String screen) {
        if (out.containsKey("select_all") && !(out.get("select_all") instanceof Boolean)) {
            throw new SecurityException("PAYLOAD_INVALID: key 'select_all' must be boolean");
        }
        if (out.containsKey("repeat_delay_ms")) {
            Long d = SwipeValidator.parseStrictIntegralLongOrNull(out.get("repeat_delay_ms"), false);
            if (d == null || d < 0L || d > 250L) {
                throw new SecurityException("PAYLOAD_INVALID: key 'repeat_delay_ms' must be an integer in [0, 250]");
            }
            out.put("repeat_delay_ms", d);
        }
        if (out.containsKey("sequence") && out.get("sequence") != null) {
            Object rawSeq = out.get("sequence");
            if (!(rawSeq instanceof List)) {
                throw new SecurityException("PAYLOAD_INVALID: key 'sequence' must be a non-empty array");
            }
            List<?> seq = (List<?>) rawSeq;
            if (seq.isEmpty() || seq.size() > MAX_KEY_SEQUENCE_STEPS) {
                throw new SecurityException(
                        "PAYLOAD_INVALID: key 'sequence' length must be in [1, " + MAX_KEY_SEQUENCE_STEPS + "]");
            }
            List<Map<String, Object>> normalizedSeq = new ArrayList<>(seq.size());
            long totalStrokes = 0L;
            for (int i = 0; i < seq.size(); i++) {
                Object entryObj = seq.get(i);
                if (!(entryObj instanceof Map)) {
                    throw new SecurityException("PAYLOAD_INVALID: key sequence[" + i + "] must be an object");
                }
                Map<String, Object> item = new LinkedHashMap<>((Map<String, Object>) entryObj);
                if (item.containsKey("select_all") && !(item.get("select_all") instanceof Boolean)) {
                    throw new SecurityException("PAYLOAD_INVALID: key sequence[" + i + "] 'select_all' must be boolean");
                }
                boolean selAll = Boolean.TRUE.equals(item.get("select_all"));
                String rawKc = extractTrimmedNonEmpty(item, "keycode");
                if (rawKc.isEmpty()) {
                    rawKc = extractTrimmedNonEmpty(item, "key");
                }
                rawKc = rawKc.toUpperCase(Locale.ROOT);
                if (selAll || "SELECT_ALL".equals(rawKc)) {
                    item.put("keycode", "A");
                    item.put("modifiers", Collections.singletonList("CTRL"));
                    rawKc = "A";
                } else {
                    if (rawKc.isEmpty()) {
                        throw new SecurityException("MISSING_FIELD: key sequence[" + i + "] missing required field 'keycode'");
                    }
                    checkNotBgHome(rawKc, screen);
                    item.put("keycode", rawKc);
                    Object rawMods = item.containsKey("modifiers") ? item.get("modifiers") : item.get("meta");
                    List<String> mods = normalizeKeyModifiers(rawMods);
                    if (!mods.isEmpty()) {
                        item.put("modifiers", mods);
                    }
                }
                long rep = 1L;
                if (item.containsKey("repeat")) {
                    Long parsed = SwipeValidator.parseStrictIntegralLongOrNull(item.get("repeat"), false);
                    if (parsed == null || parsed < 1L || parsed > MAX_KEY_REPEAT) {
                        throw new SecurityException(
                                "PAYLOAD_INVALID: key sequence[" + i + "] repeat must be in [1, " + MAX_KEY_REPEAT + "]");
                    }
                    rep = parsed;
                }
                totalStrokes += rep;
                if (totalStrokes > MAX_KEY_REPEAT) {
                    throw new SecurityException(
                            "PAYLOAD_INVALID: total key sequence strokes exceed cap " + MAX_KEY_REPEAT);
                }
                item.put("repeat", rep);
                normalizedSeq.add(item);
            }
            out.put("sequence", normalizedSeq);
            return;
        }

        boolean selectAll = Boolean.TRUE.equals(out.get("select_all"));
        String kc = extractTrimmedNonEmpty(out, "keycode");
        if (kc.isEmpty()) {
            kc = extractTrimmedNonEmpty(out, "key");
        }
        kc = kc.toUpperCase(Locale.ROOT);
        if (selectAll || "SELECT_ALL".equals(kc)) {
            out.put("keycode", "A");
            out.put("modifiers", Collections.singletonList("CTRL"));
            kc = "A";
        } else {
            if (kc.isEmpty()) {
                throw new SecurityException("MISSING_FIELD: key requires 'keycode' (or 'select_all': true)");
            }
            checkNotBgHome(kc, screen);
            out.put("keycode", kc);
            Object rawMods = out.containsKey("modifiers") ? out.get("modifiers") : out.get("meta");
            List<String> mods = normalizeKeyModifiers(rawMods);
            if (!mods.isEmpty()) {
                out.put("modifiers", mods);
            }
        }
        if (out.containsKey("repeat")) {
            Long rep = SwipeValidator.parseStrictIntegralLongOrNull(out.get("repeat"), false);
            if (rep == null || rep < 1L || rep > MAX_KEY_REPEAT) {
                throw new SecurityException("PAYLOAD_INVALID: key 'repeat' must be an integer in [1, " + MAX_KEY_REPEAT + "]");
            }
            out.put("repeat", rep);
        }
    }

    private static long parseExactPxCoord(Object raw, double finiteVal, String fieldName) {
        if (raw instanceof BigDecimal) {
            try {
                return ((BigDecimal) raw).longValueExact();
            } catch (ArithmeticException ae) {
                throw new SecurityException(
                        "PAYLOAD_INVALID: ui.drag '" + fieldName + "' must be an integer for coord_space 'px'", ae);
            }
        }
        if (raw instanceof BigInteger) {
            try {
                return ((BigInteger) raw).longValueExact();
            } catch (ArithmeticException ae) {
                throw new SecurityException(
                        "PAYLOAD_INVALID: ui.drag '" + fieldName + "' must be an integer for coord_space 'px'", ae);
            }
        }
        if (raw instanceof Byte || raw instanceof Short || raw instanceof Integer || raw instanceof Long) {
            return ((Number) raw).longValue();
        }
        if (raw instanceof String) {
            try {
                return new BigDecimal(((String) raw).trim()).longValueExact();
            } catch (NumberFormatException | ArithmeticException ex) {
                throw new SecurityException(
                        "PAYLOAD_INVALID: ui.drag '" + fieldName + "' must be an integer for coord_space 'px'", ex);
            }
        }
        if (!Double.isFinite(finiteVal) || Math.rint(finiteVal) != finiteVal) {
            throw new SecurityException(
                    "PAYLOAD_INVALID: ui.drag '" + fieldName + "' must be an integer for coord_space 'px'");
        }
        return (long) finiteVal;
    }

    /**
     * Deterministically apply atomic full-text replacement semantics (`ACTION_SET_TEXT`),
     * discarding `existingDraft` completely so `EditText` cursor splicing never occurs.
     */
    public static String applyAtomicReplaceText(String existingDraft, String replacementText) {
        // existingDraft is intentionally discarded in full; ACTION_SET_TEXT replaces buffer atomically.
        return replacementText == null ? "" : replacementText;
    }

    /**
     * Compute structural node diff (`changed_nodes`) between two compact `@n1..@nK` snapshots.
     */
    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> computeChangedNodes(
            List<Map<String, Object>> previousNodes,
            List<Map<String, Object>> currentNodes
    ) {
        Set<String> prevFingerprints = new HashSet<>();
        if (previousNodes != null) {
            for (Map<String, Object> n : previousNodes) {
                prevFingerprints.add(MiniJson.canonicalize(n));
            }
        }
        List<Map<String, Object>> changed = new ArrayList<>();
        if (currentNodes != null) {
            for (Map<String, Object> n : currentNodes) {
                if (!prevFingerprints.contains(MiniJson.canonicalize(n))) {
                    changed.add(n);
                }
            }
        }
        return changed;
    }

    /**
     * Normalize a package or component token identically to OwnerPolicy:
     * strip Unicode format (Cf), control, and whitespace characters, lowercase with Locale.ROOT,
     * and drop any trailing `/component` suffix.
     */
    static String normalizePackageToken(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            int cp = raw.codePointAt(i);
            boolean hiddenOrSpace = cp == 0x034F
                    || cp == 0x180E
                    || Character.isISOControl(cp)
                    || Character.getType(cp) == Character.FORMAT
                    || Character.isWhitespace(cp)
                    || Character.isSpaceChar(cp);
            if (!hiddenOrSpace) {
                sb.appendCodePoint(cp);
            }
            if (Character.isSupplementaryCodePoint(cp)) {
                i++;
            }
        }
        String clean = sb.toString().toLowerCase(Locale.ROOT);
        int slash = clean.indexOf('/');
        if (slash >= 0) {
            clean = clean.substring(0, slash);
        }
        return clean;
    }

    /**
     * Mask any Set-of-Mark box belonging to a package in `excludePackages`.
     */
    public static List<Map<String, Object>> maskExcludedPackages(
            List<Map<String, Object>> somBoxes,
            Set<String> excludePackages
    ) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (somBoxes == null) return out;
        Set<String> normalizedExcluded = new HashSet<>();
        if (excludePackages != null) {
            for (String ex : excludePackages) {
                String norm = normalizePackageToken(ex);
                if (!norm.isEmpty()) {
                    normalizedExcluded.add(norm);
                }
            }
        }
        for (Map<String, Object> box : somBoxes) {
            if (box == null) {
                continue;
            }
            Object rawPkg = box.get("package");
            String normPkg = rawPkg instanceof String ? normalizePackageToken((String) rawPkg) : "";
            if (!normPkg.isEmpty() && normalizedExcluded.contains(normPkg)) {
                Map<String, Object> masked = new LinkedHashMap<>();
                masked.put("ref", box.getOrDefault("ref", ""));
                masked.put("package", normPkg);
                masked.put("masked", Boolean.TRUE);
                masked.put("text", "[MASKED_PACKAGE]");
                out.add(masked);
            } else {
                out.add(new LinkedHashMap<>(box));
            }
        }
        return out;
    }

    /**
     * Compare two serialized accessibility tree snapshots to determine UI layout quiescence.
     */
    @SuppressWarnings("unchecked")
    public static boolean isTreeQuiescent(String previousTreeJson, String currentTreeJson) {
        if (previousTreeJson == null || currentTreeJson == null) {
            return false;
        }
        Object p = MiniJson.parse(previousTreeJson);
        Object c = MiniJson.parse(currentTreeJson);
        if (!(p instanceof Map) || !(c instanceof Map)) {
            return false;
        }
        Object pNodes = ((Map<String, Object>) p).get("nodes");
        Object cNodes = ((Map<String, Object>) c).get("nodes");
        return MiniJson.stringify(pNodes, true).equals(MiniJson.stringify(cNodes, true));
    }

    /**
     * Strip sensitive values (`text`, `value`, `hint`, `desc`, `contentDescription`) on any
     * accessibility node where `password == true` or `isPassword == true`.
     */
    public static String redactSensitiveNodes(String treeJson) {
        Object parsed = MiniJson.parse(treeJson);
        Object scrubbed = redactNodeRecursive(parsed);
        return MiniJson.stringify(scrubbed, false);
    }

    @SuppressWarnings("unchecked")
    private static Object redactNodeRecursive(Object node) {
        if (node instanceof List) {
            List<?> src = (List<?>) node;
            List<Object> out = new ArrayList<>(src.size());
            for (Object item : src) {
                out.add(redactNodeRecursive(item));
            }
            return out;
        }
        if (node instanceof Map) {
            Map<String, Object> map = (Map<String, Object>) node;
            boolean isPassword = Boolean.TRUE.equals(map.get("password"))
                    || Boolean.TRUE.equals(map.get("isPassword"))
                    || Boolean.TRUE.equals(map.get("is_password"))
                    || "password".equalsIgnoreCase(String.valueOf(map.getOrDefault("input_type", "")));

            Map<String, Object> copy = new LinkedHashMap<>();
            for (Map.Entry<String, Object> entry : map.entrySet()) {
                String k = entry.getKey();
                Object v = entry.getValue();
                if (isPassword && isTextCarryingField(k) && v != null && !String.valueOf(v).isEmpty()) {
                    copy.put(k, "[REDACTED_PASSWORD]");
                } else {
                    copy.put(k, redactNodeRecursive(v));
                }
            }
            return copy;
        }
        return node;
    }

    private static boolean isTextCarryingField(String key) {
        if (key == null) return false;
        String low = key.trim().toLowerCase(Locale.ROOT);
        return "text".equals(low)
                || "value".equals(low)
                || "hint".equals(low)
                || "desc".equals(low)
                || "content_desc".equals(low)
                || "contentdescription".equals(low)
                || "content_description".equals(low);
    }

    private static long toLong(Object val, long fallback) {
        if (val instanceof Number) {
            return ((Number) val).longValue();
        }
        if (val != null) {
            try {
                return Long.parseLong(String.valueOf(val).trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    // -------------------------------------------------------------------------
    // Item-Level Preconditions & SKIP_AND_DEFER_TO_END_REPORT Execution Engine
    // -------------------------------------------------------------------------

    public interface StepExecutor {
        Map<String, Object> execute(Map<String, Object> normalizedStep) throws Exception;
    }

    public interface StateObserver {
        Map<String, Object> observe(Map<String, Object> itemGroup, int waveIndex) throws Exception;
    }

    public static final class PreconditionResult {
        public final boolean matched;
        public final String reason;
        public final Map<String, Object> expectedState;
        public final Map<String, Object> observedState;

        public PreconditionResult(
                boolean matched,
                String reason,
                Map<String, Object> expectedState,
                Map<String, Object> observedState
        ) {
            this.matched = matched;
            this.reason = reason;
            this.expectedState = expectedState;
            this.observedState = observedState;
        }
    }

    public static final class UnexpectedFinding {
        public final String itemId;
        public final int waveIndex;
        public final int stepIndex;
        public final String reason;
        public final Map<String, Object> expectedState;
        public final Map<String, Object> observedState;
        public final String action;
        public final long timestampMs;

        public UnexpectedFinding(
                String itemId,
                int waveIndex,
                int stepIndex,
                String reason,
                Map<String, Object> expectedState,
                Map<String, Object> observedState,
                String action,
                long timestampMs
        ) {
            this.itemId = itemId;
            this.waveIndex = waveIndex;
            this.stepIndex = stepIndex;
            this.reason = reason;
            this.expectedState = expectedState;
            this.observedState = observedState;
            this.action = action;
            this.timestampMs = timestampMs;
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("item_id", itemId);
            m.put("wave_index", waveIndex);
            m.put("step_index", stepIndex);
            m.put("reason", reason);
            m.put("expected_state", expectedState);
            m.put("observed_state", observedState);
            m.put("action", action);
            m.put("timestamp_ms", timestampMs);
            return m;
        }
    }

    @SuppressWarnings("unchecked")
    public static PreconditionResult evaluatePreconditions(
            Map<String, Object> preconditions,
            Map<String, Object> observedState
    ) {
        Map<String, Object> pre = preconditions == null ? Collections.emptyMap() : preconditions;
        Map<String, Object> obs = observedState == null ? Collections.emptyMap() : observedState;
        Map<String, Object> expectedSummary = new LinkedHashMap<>();
        if (pre.isEmpty()) {
            return new PreconditionResult(true, null, expectedSummary, obs);
        }

        if (pre.containsKey("expect_package")) {
            String exp = String.valueOf(pre.get("expect_package")).trim();
            expectedSummary.put("package", exp);
            if (!exp.equals(String.valueOf(obs.getOrDefault("package", "")).trim())) {
                return new PreconditionResult(false, "PRECONDITION_MISMATCH:expect_package", expectedSummary, obs);
            }
        }
        if (pre.containsKey("expect_header")) {
            String exp = String.valueOf(pre.get("expect_header")).trim();
            expectedSummary.put("header", exp);
            if (!exp.equals(String.valueOf(obs.getOrDefault("header", "")).trim())) {
                return new PreconditionResult(false, "PRECONDITION_MISMATCH:expect_header", expectedSummary, obs);
            }
        }
        if (pre.containsKey("expect_empty_composer")) {
            boolean expEmpty = Boolean.TRUE.equals(pre.get("expect_empty_composer"));
            expectedSummary.put("composer_empty", expEmpty);
            boolean obsEmpty;
            if (obs.containsKey("composer_empty")) {
                obsEmpty = Boolean.TRUE.equals(obs.get("composer_empty"));
            } else {
                long txtLen = toLong(obs.get("composer_text_len"), String.valueOf(obs.getOrDefault("composer_text", "")).length());
                obsEmpty = txtLen == 0L;
            }
            if (obsEmpty != expEmpty) {
                return new PreconditionResult(false, "PRECONDITION_MISMATCH:expect_empty_composer", expectedSummary, obs);
            }
        }
        if (Boolean.TRUE.equals(pre.get("forbid_unread_drift"))) {
            expectedSummary.put("unread_badge_delta", 0L);
            long delta = toLong(obs.get("unread_badge_delta"), 0L);
            if (delta != 0L || Boolean.TRUE.equals(obs.get("unread_drift"))) {
                return new PreconditionResult(false, "PRECONDITION_MISMATCH:forbid_unread_drift", expectedSummary, obs);
            }
        }
        if (pre.containsKey("expect_node_present")) {
            String needle = String.valueOf(pre.get("expect_node_present")).trim();
            expectedSummary.put("node_present", needle);
            Object rawNodes = obs.containsKey("present_nodes") ? obs.get("present_nodes") : obs.get("nodes");
            if (!needle.isEmpty() && !nodeListMatches(rawNodes, needle)) {
                return new PreconditionResult(false, "PRECONDITION_MISMATCH:expect_node_present", expectedSummary, obs);
            }
        }
        if (pre.containsKey("expect_node_absent")) {
            String needle = String.valueOf(pre.get("expect_node_absent")).trim();
            expectedSummary.put("node_absent", needle);
            Object rawNodes = obs.containsKey("present_nodes") ? obs.get("present_nodes") : obs.get("nodes");
            if (!needle.isEmpty() && nodeListMatches(rawNodes, needle)) {
                return new PreconditionResult(false, "PRECONDITION_MISMATCH:expect_node_absent", expectedSummary, obs);
            }
        }
        return new PreconditionResult(true, null, expectedSummary, obs);
    }

    private static boolean nodeListMatches(Object rawNodes, String needle) {
        if (!(rawNodes instanceof List)) return false;
        for (Object n : (List<?>) rawNodes) {
            if (n instanceof String && ((String) n).contains(needle)) {
                return true;
            }
            if (n instanceof Map) {
                Map<?, ?> nm = (Map<?, ?>) n;
                for (String k : Arrays.asList("id", "text", "desc", "contentDescription", "content_description", "resource_id")) {
                    Object v = nm.get(k);
                    if (v != null && String.valueOf(v).contains(needle)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> executeItemGroups(
            List<Map<String, Object>> itemGroups,
            StepExecutor executor,
            StateObserver observer,
            Runnable stopBgFn,
            int waveIndex,
            long nowMs
    ) {
        List<Map<String, Object>> executedActions = new ArrayList<>();
        List<Map<String, Object>> unexpectedFindings = new ArrayList<>();
        boolean transportAborted = false;
        boolean stopBgCalled = false;

        try {
            if (itemGroups != null) {
                for (int g = 0; g < itemGroups.size(); g++) {
                    Map<String, Object> grp = itemGroups.get(g);
                    String itemId = String.valueOf(grp.getOrDefault("item_id", "item_" + g));
                    Map<String, Object> pre = grp.get("preconditions") instanceof Map
                            ? (Map<String, Object>) grp.get("preconditions")
                            : Collections.emptyMap();
                    List<Map<String, Object>> steps = grp.get("steps") instanceof List
                            ? (List<Map<String, Object>>) grp.get("steps")
                            : Collections.emptyList();
                    List<Map<String, Object>> recNav = grp.get("recovery_nav") instanceof List
                            ? (List<Map<String, Object>>) grp.get("recovery_nav")
                            : Collections.emptyList();

                    Map<String, Object> obs = observer != null
                            ? observer.observe(grp, waveIndex)
                            : (grp.get("observed_state") instanceof Map
                                    ? (Map<String, Object>) grp.get("observed_state")
                                    : Collections.emptyMap());

                    PreconditionResult preRes = evaluatePreconditions(pre, obs);
                    if (!preRes.matched) {
                        runRecoveryNavSafe(recNav, executor);
                        unexpectedFindings.add(new UnexpectedFinding(
                                itemId,
                                waveIndex,
                                0,
                                preRes.reason,
                                preRes.expectedState,
                                preRes.observedState,
                                "SKIPPED_LEFT_UNTOUCHED",
                                nowMs
                        ).toMap());
                        continue;
                    }

                    for (int s = 0; s < steps.size(); s++) {
                        Map<String, Object> norm = normalizeStepMap(steps.get(s));
                        Map<String, Object> res = executor.execute(norm);
                        if (res != null && Boolean.FALSE.equals(res.get("ok"))) {
                            runRecoveryNavSafe(recNav, executor);
                            unexpectedFindings.add(new UnexpectedFinding(
                                    itemId,
                                    waveIndex,
                                    s,
                                    "STEP_FAILED:" + res.getOrDefault("error", "unknown"),
                                    preRes.expectedState,
                                    preRes.observedState,
                                    "SKIPPED_LEFT_UNTOUCHED",
                                    nowMs
                            ).toMap());
                            break;
                        }
                        Map<String, Object> rec = new LinkedHashMap<>();
                        rec.put("item_id", itemId);
                        rec.put("wave_index", waveIndex);
                        rec.put("step_index", s);
                        rec.put("cmd", norm.get("cmd"));
                        executedActions.add(rec);
                    }
                }
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception exc) {
            if (exc instanceof IllegalArgumentException
                    && exc.getMessage() != null
                    && exc.getMessage().startsWith("EXCLUDE_PACKAGES_INVALID")) {
                throw (IllegalArgumentException) exc;
            }
            transportAborted = true;
            unexpectedFindings.add(new UnexpectedFinding(
                    "wave_transport",
                    waveIndex,
                    0,
                    "EXECUTION_EXCEPTION:" + exc.getMessage(),
                    Collections.emptyMap(),
                    Collections.emptyMap(),
                    "SKIPPED_LEFT_UNTOUCHED",
                    nowMs
            ).toMap());
        } finally {
            if (stopBgFn != null) {
                stopBgFn.run();
                stopBgCalled = true;
            }
        }

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("ok", !transportAborted);
        report.put("status", (!unexpectedFindings.isEmpty() || transportAborted) ? "COMPLETED_WITH_SKIPS" : "COMPLETED");
        report.put("approvals_before_execution", 1);
        report.put("approvals_during_execution", 0);
        report.put("approvals_after_execution", 0);
        report.put("teardown_stop_bg_verified", stopBgCalled);
        report.put("executed_actions", executedActions);
        report.put("unexpected_findings", unexpectedFindings);
        return report;
    }

    private static final Set<String> READONLY_RECOVERY_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "ping", "start_bg", "session.open", "launch", "app.launch",
                    "wait_ms", "ui.wait_ms", "ui.wait_idle", "tree", "ui.tree",
                    "swipe", "ui.swipe", "screenshot", "ui.screenshot",
                    "stop_bg", "session.close",
                    "ui.assert_header", "ui.scroll_until_visible", "ui.wait_tree_settle", "ui.observe_state",
                    "ui.rehydrate_observation",
                    "device.capabilities", "device.guide",
                    "stream.stop", "stream.status", "stream.frame",
                    "vr.copilot.status"
            ))
    );

    private static void runRecoveryNavSafe(List<Map<String, Object>> recNav, StepExecutor executor) throws Exception {
        if (recNav == null || recNav.isEmpty()) return;
        for (Map<String, Object> rStep : recNav) {
            String cmd = String.valueOf(rStep.getOrDefault("cmd", "")).trim().toLowerCase(Locale.ROOT);
            if (!READONLY_RECOVERY_OPS.contains(cmd)) {
                throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: non-readonly recovery_nav op '" + cmd + "'");
            }
            if ("swipe".equals(cmd) || "ui.swipe".equals(cmd)) {
                String swipeErr = validateReadOnlySwipe(rStep);
                if (swipeErr != null) {
                    throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: " + swipeErr);
                }
            }
            executor.execute(normalizeStepMap(rStep));
        }
    }

    private static void resolveTapCoordsOrThrow(Map<String, Object> out, String opName) {
        if (out.containsKey("x") && out.containsKey("y")) {
            Double x = SwipeValidator.parseFiniteDoubleOrNull(out.get("x"));
            Double y = SwipeValidator.parseFiniteDoubleOrNull(out.get("y"));
            if (x == null || y == null || x < 0.0 || y < 0.0) {
                throw new SecurityException("PAYLOAD_INVALID: " + opName + " requires non-negative finite x, y");
            }
            out.put("x", Math.round(x));
            out.put("y", Math.round(y));
            return;
        }
        if (out.get("bounds") instanceof List) {
            List<?> b = (List<?>) out.get("bounds");
            if (b.size() == 4) {
                Double l = SwipeValidator.parseFiniteDoubleOrNull(b.get(0));
                Double t = SwipeValidator.parseFiniteDoubleOrNull(b.get(1));
                Double r = SwipeValidator.parseFiniteDoubleOrNull(b.get(2));
                Double bot = SwipeValidator.parseFiniteDoubleOrNull(b.get(3));
                if (l == null || t == null || r == null || bot == null || l < 0.0 || t < 0.0 || r < l || bot < t) {
                    throw new SecurityException("PAYLOAD_INVALID: " + opName + " has invalid bounds");
                }
                out.put("x", Math.round((l + r) / 2.0));
                out.put("y", Math.round((t + bot) / 2.0));
                return;
            }
        }
        throw new SecurityException("PAYLOAD_INVALID: " + opName + " requires x, y or 4-element bounds");
    }

    static String validateReadOnlySwipe(Map<String, Object> step) {
        return SwipeValidator.validateReadOnlySwipe(step, "recovery_nav");
    }

    // -------------------------------------------------------------------------
    // Package-private RFC 8259 Pure-Stdlib JSON Parser & Canonical Serializer
    // -------------------------------------------------------------------------

    static final class MiniJson {
        private MiniJson() {}

        static Object parse(String raw) {
            if (raw == null) {
                throw new IllegalArgumentException("JSON input cannot be null");
            }
            Parser p = new Parser(raw);
            Object val = p.readValue();
            p.skipWs();
            if (p.pos != p.src.length()) {
                throw new IllegalArgumentException("Trailing characters after JSON value at index " + p.pos);
            }
            return val;
        }

        static String canonicalize(Object value) {
            return stringify(value, true);
        }

        @SuppressWarnings("unchecked")
        static String stringify(Object value, boolean sortKeys) {
            StringBuilder sb = new StringBuilder();
            writeJson(sb, value, sortKeys);
            return sb.toString();
        }

        @SuppressWarnings("unchecked")
        private static void writeJson(StringBuilder sb, Object value, boolean sortKeys) {
            if (value == null) {
                sb.append("null");
                return;
            }
            if (value instanceof Boolean) {
                sb.append(((Boolean) value) ? "true" : "false");
                return;
            }
            if (value instanceof Number) {
                sb.append(value.toString());
                return;
            }
            if (value instanceof String) {
                quoteString(sb, (String) value);
                return;
            }
            if (value instanceof List) {
                List<?> list = (List<?>) value;
                sb.append('[');
                for (int i = 0; i < list.size(); i++) {
                    if (i > 0) sb.append(',');
                    writeJson(sb, list.get(i), sortKeys);
                }
                sb.append(']');
                return;
            }
            if (value instanceof Map) {
                Map<String, Object> rawMap = (Map<String, Object>) value;
                Map<String, Object> iterMap = sortKeys ? new TreeMap<>(rawMap) : rawMap;
                sb.append('{');
                boolean first = true;
                for (Map.Entry<String, Object> e : iterMap.entrySet()) {
                    if (!first) sb.append(',');
                    first = false;
                    quoteString(sb, e.getKey());
                    sb.append(':');
                    writeJson(sb, e.getValue(), sortKeys);
                }
                sb.append('}');
                return;
            }
            quoteString(sb, String.valueOf(value));
        }

        static void quoteString(StringBuilder sb, String s) {
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': sb.append("\\\""); break;
                    case '\\': sb.append("\\\\"); break;
                    case '\b': sb.append("\\b"); break;
                    case '\f': sb.append("\\f"); break;
                    case '\n': sb.append("\\n"); break;
                    case '\r': sb.append("\\r"); break;
                    case '\t': sb.append("\\t"); break;
                    default:
                        if (c < 0x20) {
                            sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                }
            }
            sb.append('"');
        }

        private static final class Parser {
            final String src;
            int pos = 0;

            Parser(String src) {
                this.src = src;
            }

            void skipWs() {
                while (pos < src.length()) {
                    char c = src.charAt(pos);
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                        pos++;
                    } else {
                        break;
                    }
                }
            }

            Object readValue() {
                skipWs();
                if (pos >= src.length()) {
                    throw new IllegalArgumentException("Unexpected end of JSON");
                }
                char c = src.charAt(pos);
                if (c == '{') return readObject();
                if (c == '[') return readArray();
                if (c == '"') return readString();
                if (c == 't' || c == 'f') return readBoolean();
                if (c == 'n') return readNull();
                if (c == '-' || (c >= '0' && c <= '9')) return readNumber();
                throw new IllegalArgumentException("Unexpected char '" + c + "' at " + pos);
            }

            Map<String, Object> readObject() {
                pos++; // '{'
                Map<String, Object> map = new LinkedHashMap<>();
                skipWs();
                if (pos < src.length() && src.charAt(pos) == '}') {
                    pos++;
                    return map;
                }
                while (true) {
                    skipWs();
                    String key = readString();
                    skipWs();
                    if (pos >= src.length() || src.charAt(pos) != ':') {
                        throw new IllegalArgumentException("Expected ':' at " + pos);
                    }
                    pos++;
                    Object val = readValue();
                    map.put(key, val);
                    skipWs();
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated JSON object");
                    }
                    char sep = src.charAt(pos++);
                    if (sep == '}') break;
                    if (sep != ',') {
                        throw new IllegalArgumentException("Expected ',' or '}' at " + (pos - 1));
                    }
                }
                return map;
            }

            List<Object> readArray() {
                pos++; // '['
                List<Object> list = new ArrayList<>();
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ']') {
                    pos++;
                    return list;
                }
                while (true) {
                    list.add(readValue());
                    skipWs();
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated JSON array");
                    }
                    char sep = src.charAt(pos++);
                    if (sep == ']') break;
                    if (sep != ',') {
                        throw new IllegalArgumentException("Expected ',' or ']' at " + (pos - 1));
                    }
                }
                return list;
            }

            String readString() {
                if (pos >= src.length() || src.charAt(pos) != '"') {
                    throw new IllegalArgumentException("Expected '\"' at " + pos);
                }
                pos++;
                StringBuilder sb = new StringBuilder();
                while (pos < src.length()) {
                    char c = src.charAt(pos++);
                    if (c == '"') {
                        return sb.toString();
                    }
                    if (c == '\\') {
                        if (pos >= src.length()) {
                            throw new IllegalArgumentException("Unterminated string escape");
                        }
                        char esc = src.charAt(pos++);
                        switch (esc) {
                            case '"': sb.append('"'); break;
                            case '\\': sb.append('\\'); break;
                            case '/': sb.append('/'); break;
                            case 'b': sb.append('\b'); break;
                            case 'f': sb.append('\f'); break;
                            case 'n': sb.append('\n'); break;
                            case 'r': sb.append('\r'); break;
                            case 't': sb.append('\t'); break;
                            case 'u':
                                if (pos + 4 > src.length()) {
                                    throw new IllegalArgumentException("Invalid \\uXXXX escape");
                                }
                                int cp = Integer.parseInt(src.substring(pos, pos + 4), 16);
                                sb.append((char) cp);
                                pos += 4;
                                break;
                            default:
                                throw new IllegalArgumentException("Invalid escape \\" + esc);
                        }
                    } else {
                        sb.append(c);
                    }
                }
                throw new IllegalArgumentException("Unterminated JSON string");
            }

            Boolean readBoolean() {
                if (src.startsWith("true", pos)) {
                    pos += 4;
                    return Boolean.TRUE;
                }
                if (src.startsWith("false", pos)) {
                    pos += 5;
                    return Boolean.FALSE;
                }
                throw new IllegalArgumentException("Invalid boolean token at " + pos);
            }

            Object readNull() {
                if (src.startsWith("null", pos)) {
                    pos += 4;
                    return null;
                }
                throw new IllegalArgumentException("Invalid null token at " + pos);
            }

            Number readNumber() {
                int start = pos;
                boolean isFloat = false;
                if (src.charAt(pos) == '-') pos++;
                while (pos < src.length()) {
                    char c = src.charAt(pos);
                    if (c >= '0' && c <= '9') {
                        pos++;
                    } else if (c == '.' || c == 'e' || c == 'E' || c == '+') {
                        isFloat = true;
                        pos++;
                    } else if (c == '-' && pos > start && (src.charAt(pos - 1) == 'e' || src.charAt(pos - 1) == 'E')) {
                        isFloat = true;
                        pos++;
                    } else {
                        break;
                    }
                }
                String tok = src.substring(start, pos);
                if (isFloat) { return Double.valueOf(tok); }
                try {
                    return Long.valueOf(tok);
                } catch (NumberFormatException ignored) {
                    return new BigInteger(tok);
                }
            }
        }
    }
}
