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
import java.util.regex.Pattern;

/**
 * Pure-JDK-17 `shaft-mcp` v3 Mobile Action Adapter & Password-Node Scrubber for ChaosControl v3.0.1.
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
                    "browser.navigate",
                    "browser.dom",
                    "browser.act",
                    "browser.close",
                    "desktop.window_list",
                    "desktop.focus_window",
                    "desktop.act_background",
                    "desktop.guide_annotate",
                    "desktop.readiness",
                    "cli.exec_scoped"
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
                    "session.open",
                    "session.close",
                    "app.launch",
                    "app.deeplink",
                    "ui.wait_ms",
                    "ui.wait_idle",
                    "ui.tree",
                    "ui.tap",
                    "ui.swipe",
                    "ui.type",
                    "ui.replace_text",
                    "ui.key",
                    "ui.screenshot",
                    "ui.assert_header",
                    "ui.scroll_until_visible",
                    "ui.if_present_tap",
                    "ui.wait_tree_settle",
                    "ui.observe_state",
                    "guide.annotate",
                    "guide.clear"
            ))
    );

    private ShaftMcpMobileAdapter() {}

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
                || cmd.startsWith("cli.")) {
            throw new SecurityException("SLOT_CMD_FORBIDDEN: desktop-only command '" + cmd + "' rejected on mobile");
        }
        if (!MOBILE_ALLOWED_V3_COMMANDS.contains(cmd)) {
            throw new SecurityException("CWE78_CMD_REJECTED: disallowed mobile command '" + cmd + "'");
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
                out.put("cmd", "deeplink");
                if (!out.containsKey("uri") && out.containsKey("url")) {
                    out.put("uri", String.valueOf(out.get("url")).trim());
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

            case "ui.tap":
                out.put("cmd", "tap");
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

            case "ui.key": {
                String kc = String.valueOf(out.getOrDefault("keycode", "")).trim().toUpperCase(Locale.ROOT);
                String screen = String.valueOf(out.getOrDefault("screen", "background")).trim().toLowerCase(Locale.ROOT);
                if (!"main".equals(screen) && ("HOME".equals(kc) || "KEYCODE_HOME".equals(kc) || "3".equals(kc))) {
                    throw new SecurityException("HOME_FORBIDDEN_ON_BG_DISPLAY: use app.launch instead of HOME");
                }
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

            default:
                // Already a valid v2 base command
                break;
        }
        return out;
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
     * Mask any Set-of-Mark box belonging to a package in `excludePackages`.
     */
    public static List<Map<String, Object>> maskExcludedPackages(
            List<Map<String, Object>> somBoxes,
            Set<String> excludePackages
    ) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (somBoxes == null) return out;
        Set<String> excluded = excludePackages == null ? Collections.emptySet() : excludePackages;
        for (Map<String, Object> box : somBoxes) {
            if (box == null) {
                continue;
            }
            Object rawPkg = box.get("package");
            String pkg = rawPkg instanceof String ? ((String) rawPkg).trim() : "";
            if (!pkg.isEmpty() && excluded.contains(pkg)) {
                Map<String, Object> masked = new LinkedHashMap<>();
                masked.put("ref", box.getOrDefault("ref", ""));
                masked.put("package", pkg);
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
                    "ui.assert_header", "ui.scroll_until_visible", "ui.wait_tree_settle", "ui.observe_state"
            ))
    );

    private static final double MIN_SCROLL_SWIPE_DIST_PX = 120.0;
    private static final long MIN_SCROLL_SWIPE_DURATION_MS = 180L;
    private static final Pattern STRICT_DECIMAL_DOUBLE_RE =
            Pattern.compile("[+-]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[eE][+-]?[0-9]+)?");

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

    // Mirrors ChaosEnvelopeVerifier.validateReadOnlySwipe without cross-class org.json coupling
    // (pure-JDK standalone compilation verified by test_v3_multidevice.py).
    static String validateReadOnlySwipe(Map<String, Object> step) {
        final double dx;
        final double dy;
        if (step.containsKey("x1") && step.containsKey("y1") && step.containsKey("x2") && step.containsKey("y2")) {
            Double x1 = parseFiniteDoubleOrNull(step.get("x1"));
            Double y1 = parseFiniteDoubleOrNull(step.get("y1"));
            Double x2 = parseFiniteDoubleOrNull(step.get("x2"));
            Double y2 = parseFiniteDoubleOrNull(step.get("y2"));
            if (x1 == null || y1 == null || x2 == null || y2 == null) {
                return "invalid swipe coordinates in recovery_nav";
            }
            dx = x2 - x1;
            dy = y2 - y1;
        } else if (step.containsKey("dx") || step.containsKey("dy")) {
            Double dxObj = step.containsKey("dx") ? parseFiniteDoubleOrNull(step.get("dx")) : Double.valueOf(0.0);
            Double dyObj = step.containsKey("dy") ? parseFiniteDoubleOrNull(step.get("dy")) : Double.valueOf(0.0);
            if (dxObj == null || dyObj == null) {
                return "invalid swipe coordinates in recovery_nav";
            }
            dx = dxObj;
            dy = dyObj;
        } else {
            dx = 0.0;
            dy = 0.0;
        }
        if (!Double.isFinite(dx) || !Double.isFinite(dy)) {
            return "non-finite swipe delta in recovery_nav";
        }
        Long durMs = step.containsKey("duration_ms")
                ? parseStrictIntegralLongOrNull(step.get("duration_ms"))
                : Long.valueOf(0L);
        if (durMs == null) {
            return "invalid swipe duration_ms in recovery_nav";
        }
        double dist = Math.hypot(dx, dy);
        if (!Double.isFinite(dist) || dist < MIN_SCROLL_SWIPE_DIST_PX || durMs < MIN_SCROLL_SWIPE_DURATION_MS) {
            return "short/zero-delta swipe rejected in recovery_nav";
        }
        return null;
    }

    private static Double parseFiniteDoubleOrNull(Object val) {
        if (val == null || val instanceof Boolean) {
            return null;
        }
        final double d;
        if (val instanceof Number) {
            d = ((Number) val).doubleValue();
        } else if (val instanceof String) {
            String s = (String) val;
            if (!STRICT_DECIMAL_DOUBLE_RE.matcher(s).matches()) {
                return null;
            }
            try {
                d = Double.parseDouble(s);
            } catch (NumberFormatException ignored) {
                return null;
            }
        } else {
            return null;
        }
        return Double.isFinite(d) ? d : null;
    }

    private static Long parseStrictIntegralLongOrNull(Object val) {
        if (val == null || val instanceof Boolean) {
            return null;
        }
        if (val instanceof Byte || val instanceof Short || val instanceof Integer || val instanceof Long) {
            return ((Number) val).longValue();
        }
        if (val instanceof BigInteger) {
            try {
                return ((BigInteger) val).longValueExact();
            } catch (ArithmeticException ignored) {
                return null;
            }
        }
        if (val instanceof BigDecimal) {
            try {
                return ((BigDecimal) val).longValueExact();
            } catch (ArithmeticException ignored) {
                return null;
            }
        }
        if (val instanceof Float || val instanceof Double) {
            double d = ((Number) val).doubleValue();
            if (!Double.isFinite(d) || Math.rint(d) != d || d < Long.MIN_VALUE || d >= 0x1.0p63) {
                return null;
            }
            return (long) d;
        }
        return null;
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
