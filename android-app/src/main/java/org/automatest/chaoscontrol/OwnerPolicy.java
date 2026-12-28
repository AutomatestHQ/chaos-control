package org.automatest.chaoscontrol;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure-JDK-17 immutable owner-supremacy firewall and non-sensitive CommandTrace ring
 * (zero Android or org.json dependencies for direct JDK 17 testing).
 *
 * Invariants:
 *   1. Remote requests may only extend `exclude_packages` (union), never remove owner-blocked apps.
 *   2. Remote requests may never widen `allowMainDisplay=false`.
 *   3. When any owner-blocked package is visible (incl. split-screen/PiP/dialogs) OR when visible
 *      packages are unknown (`null`), screen reads, screenshots, taps, swipes, text inputs, and key
 *      injections are denied while safe escape commands (`home`, `back`, `stop_bg`, `session.close`,
 *      and `launch`/`app.launch`/`deeplink`/`app.deeplink` to a non-blocked package) stay allowed.
 *   4. Component syntax (`pkg/.Activity`) is reduced to package prefix before matching `blockedPackages`;
 *      control and Unicode format (`Cf`) characters are rejected/stripped to prevent invisibles bypass.
 *   5. `CommandTrace` records only validated token command name, ok flag, error code, duration, and
 *      timestamp (never screen text, typed input, passwords, or PII).
 */
final class OwnerPolicy {
    private static final Pattern STRICT_ANDROID_PACKAGE_RE =
            Pattern.compile("^[a-z][a-z0-9_]*(?:\\.[a-z][a-z0-9_]*)+$");
    private static final Set<String> ESCAPE_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("home", "back", "stop_bg", "session.close", "ping"))
    );
    private static final Set<String> LAUNCH_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("launch", "app.launch", "deeplink", "app.deeplink"))
    );

    static final class Decision {
        final boolean allowed;
        final String errorCode;
        final String reason;

        private Decision(boolean allowed, String errorCode, String reason) {
            this.allowed = allowed;
            this.errorCode = errorCode;
            this.reason = reason;
        }

        static Decision allow() {
            return new Decision(true, "", "");
        }

        static Decision deny(String errorCode, String reason) {
            return new Decision(false, errorCode, reason);
        }
    }

    static final class TraceEntry {
        final String cmd;
        final boolean ok;
        final String errorCode;
        final long durationMs;
        final long tsMs;

        TraceEntry(String cmd, boolean ok, String errorCode, long durationMs, long tsMs) {
            this.cmd = validateToken(cmd);
            this.ok = ok;
            this.errorCode = validateToken(errorCode);
            this.durationMs = Math.max(0L, durationMs);
            this.tsMs = Math.max(0L, tsMs);
        }

        private static String validateToken(String raw) {
            if (raw == null) {
                return "";
            }
            if (raw.isEmpty()) {
                return "";
            }
            if (raw.length() > 64) {
                return "[INVALID_TOKEN]";
            }
            for (int i = 0; i < raw.length(); i++) {
                char ch = raw.charAt(i);
                boolean ok = (ch >= 'a' && ch <= 'z')
                        || (ch >= 'A' && ch <= 'Z')
                        || (ch >= '0' && ch <= '9')
                        || ch == '.' || ch == '_' || ch == '-' || ch == ':';
                if (!ok) {
                    return "[INVALID_TOKEN]";
                }
            }
            return raw;
        }
    }

    static final class CommandTrace {
        private final int capacity;
        private final Deque<TraceEntry> ring;

        CommandTrace(int capacity) {
            if (capacity <= 0) {
                throw new IllegalArgumentException("capacity must be > 0");
            }
            this.capacity = capacity;
            this.ring = new ArrayDeque<>(capacity);
        }

        synchronized void record(String cmd, boolean ok, String errorCode, long durationMs, long tsMs) {
            if (ring.size() >= capacity) {
                ring.removeFirst();
            }
            ring.addLast(new TraceEntry(cmd, ok, errorCode, durationMs, tsMs));
        }

        synchronized List<TraceEntry> snapshot() {
            return Collections.unmodifiableList(new ArrayList<>(ring));
        }
    }

    private final Set<String> blockedPackages;
    private final boolean allowMainDisplay;

    OwnerPolicy(Collection<String> ownerBlockedPackages, boolean allowMainDisplay) {
        this.blockedPackages = normalizePackages(ownerBlockedPackages);
        this.allowMainDisplay = allowMainDisplay;
    }

    private static boolean isHiddenOrSpaceCodePoint(int cp) {
        return cp == 0x034F
                || cp == 0x180E
                || Character.isISOControl(cp)
                || Character.getType(cp) == Character.FORMAT
                || Character.isWhitespace(cp)
                || Character.isSpaceChar(cp);
    }

    private static boolean hasHiddenOrControlChar(String raw) {
        for (int i = 0; i < raw.length(); i++) {
            int cp = raw.codePointAt(i);
            if (cp == 0x034F
                    || cp == 0x180E
                    || Character.isISOControl(cp)
                    || Character.getType(cp) == Character.FORMAT) {
                return true;
            }
            if (Character.isSupplementaryCodePoint(cp)) {
                i++;
            }
        }
        return false;
    }

    private static String normalizePackage(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            int cp = raw.codePointAt(i);
            if (isHiddenOrSpaceCodePoint(cp)) {
                if (Character.isSupplementaryCodePoint(cp)) {
                    i++;
                }
                continue;
            }
            sb.appendCodePoint(cp);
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

    private static Set<String> normalizePackages(Collection<String> packages) {
        if (packages == null || packages.isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> out = new HashSet<>();
        for (String pkg : packages) {
            String clean = normalizePackage(pkg);
            if (!clean.isEmpty()) {
                out.add(clean);
            }
        }
        return Collections.unmodifiableSet(out);
    }

    Set<String> blockedPackages() {
        return blockedPackages;
    }

    boolean effectiveAllowMainDisplay(boolean remoteRequestedMainDisplay) {
        return allowMainDisplay && remoteRequestedMainDisplay;
    }

    /**
     * Normalize key injection commands (`key`/`ui.key`) targeting HOME/BACK into their escape op names.
     */
    static String resolvePolicyCommand(String cmd, String keycode) {
        if (cmd == null) {
            return "";
        }
        String normCmd = cmd.trim().toLowerCase(Locale.ROOT);
        if (("key".equals(normCmd) || "ui.key".equals(normCmd)) && keycode != null) {
            String rawKey = keycode.trim().toUpperCase(Locale.ROOT);
            if (rawKey.startsWith("KEYCODE_")) {
                rawKey = rawKey.substring("KEYCODE_".length());
            }
            if (rawKey.matches("^\\d{1,4}$")) {
                rawKey = String.valueOf(Integer.parseInt(rawKey));
            }
            if ("HOME".equals(rawKey) || "3".equals(rawKey)) {
                return "home";
            }
            if ("BACK".equals(rawKey) || "4".equals(rawKey)) {
                return "back";
            }
        }
        return normCmd;
    }

    /**
     * Strict union merge of remote-requested `exclude_packages` with owner-blocked packages.
     * Rejects null, blank, hidden/control-character, or malformed package names.
     */
    static Set<String> mergeExcludePackages(List<String> requested, Set<String> ownerBlocked) {
        Set<String> merged = new HashSet<>(normalizePackages(ownerBlocked));
        if (requested != null) {
            for (int i = 0; i < requested.size(); i++) {
                String raw = requested.get(i);
                if (raw == null) {
                    throw new IllegalArgumentException(
                            "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] must not be null");
                }
                if (hasHiddenOrControlChar(raw)) {
                    throw new IllegalArgumentException(
                            "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] contains hidden/control characters");
                }
                String clean = raw.trim().toLowerCase(Locale.ROOT);
                int slash = clean.indexOf('/');
                if (slash >= 0) {
                    clean = clean.substring(0, slash);
                }
                if (clean.isEmpty() || !STRICT_ANDROID_PACKAGE_RE.matcher(clean).matches()) {
                    throw new IllegalArgumentException(
                            "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] is not a valid Android package name");
                }
                merged.add(clean);
            }
        }
        return Collections.unmodifiableSet(merged);
    }

    /**
     * Union-only exclusion list: remote callers may add exclusions, never drop owner-blocked apps.
     */
    Set<String> effectiveExcludedPackages(Collection<String> remoteExclude) {
        Set<String> merged = new HashSet<>(blockedPackages);
        if (remoteExclude != null) {
            for (String pkg : remoteExclude) {
                String clean = normalizePackage(pkg);
                if (!clean.isEmpty()) {
                    merged.add(clean);
                }
            }
        }
        return Collections.unmodifiableSet(merged);
    }

    boolean blocksAny(Collection<String> visiblePackages) {
        if (blockedPackages.isEmpty()) {
            return false;
        }
        if (visiblePackages == null || visiblePackages.isEmpty()) {
            return true;
        }
        for (String pkg : visiblePackages) {
            if (pkg == null) {
                return true;
            }
            String clean = normalizePackage(pkg);
            if (clean.isEmpty() || blockedPackages.contains(clean)) {
                return true;
            }
        }
        return false;
    }

    Decision evaluateStep(
            String cmd,
            String targetPackage,
            Collection<String> visiblePackages,
            boolean paused
    ) {
        if (cmd == null || hasHiddenOrControlChar(cmd)) {
            return Decision.deny("INVALID_COMMAND", "empty or malformed command");
        }
        String normCmd = cmd.trim().toLowerCase(Locale.ROOT);
        if (normCmd.isEmpty()) {
            return Decision.deny("INVALID_COMMAND", "empty or malformed command");
        }
        if ("internal.local_shell".equals(normCmd)) {
            return Decision.deny("INTERNAL_LOCAL_ONLY", "internal.local_shell is restricted to local on-device terminal");
        }
        if (ESCAPE_OPS.contains(normCmd)) {
            return Decision.allow();
        }
        if (paused) {
            return Decision.deny("OWNER_PAUSED", "policy paused by owner");
        }
        if (LAUNCH_OPS.contains(normCmd)) {
            if (targetPackage == null || hasHiddenOrControlChar(targetPackage)) {
                return Decision.deny("BLOCKED_APP_TARGET", "launch target package missing or malformed");
            }
            String normTarget = normalizePackage(targetPackage);
            if (normTarget.isEmpty() || !STRICT_ANDROID_PACKAGE_RE.matcher(normTarget).matches()) {
                return Decision.deny("BLOCKED_APP_TARGET", "launch target must be a resolved Android package name");
            }
            if (blockedPackages.contains(normTarget)) {
                return Decision.deny("BLOCKED_APP_TARGET", "launch target is blocked by owner policy");
            }
            return Decision.allow();
        }
        if (!blockedPackages.isEmpty() && (visiblePackages == null || visiblePackages.isEmpty())) {
            return Decision.deny("UNKNOWN_VISIBLE_PACKAGES", "visible packages unknown under owner policy");
        }
        if (blocksAny(visiblePackages)) {
            return Decision.deny("BLOCKED_APP_VISIBLE", "owner-blocked package visible on screen");
        }
        return Decision.allow();
    }

    /**
     * Parses `dumpsys window windows` output per `Window #` block to detect visible FLAG_SECURE windows
     * on exact `displayId=<id>(?![0-9])`. Fails closed (`true`) on null/empty input.
     */
    static boolean parseDumpsysDisplayFlagSecure(String dumpsysOutput, int displayId) {
        if (dumpsysOutput == null || dumpsysOutput.trim().isEmpty()) {
            return true;
        }
        Pattern displayBoundary = Pattern.compile("displayId=" + displayId + "(?![0-9])");
        boolean inTargetDisplay = false;
        boolean isVisible = false;
        boolean hasSecure = false;
        for (String line : dumpsysOutput.split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("Window #")) {
                if (inTargetDisplay && isVisible && hasSecure) {
                    return true;
                }
                inTargetDisplay = false;
                isVisible = false;
                hasSecure = false;
            }
            if (displayBoundary.matcher(trimmed).find()) {
                inTargetDisplay = true;
            }
            if (trimmed.contains("mViewVisibility=0x0") || trimmed.contains("isOnScreen=true")) {
                isVisible = true;
            }
            if (trimmed.contains("FLAG_SECURE") || trimmed.contains("isSecure=true")) {
                hasSecure = true;
            }
        }
        return inTargetDisplay && isVisible && hasSecure;
    }
}
