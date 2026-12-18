package org.automatest.chaoscontrol;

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
                    "ui.screenshot"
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
                    } else {
                        break;
                    }
                }
                String tok = src.substring(start, pos);
                if (isFloat) { return Double.valueOf(tok); }
                return Long.valueOf(tok);
            }
        }
    }
}
