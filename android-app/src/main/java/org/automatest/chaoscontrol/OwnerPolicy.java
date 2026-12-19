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

/**
 * Pure-JDK-17 immutable owner-supremacy firewall and non-sensitive CommandTrace ring
 * (zero Android or org.json dependencies for direct JDK 17 testing).
 *
 * Invariants:
 *   1. Remote requests may only extend `exclude_packages` (union), never remove owner-blocked apps.
 *   2. Remote requests may never widen `allowMainDisplay=false`.
 *   3. When any owner-blocked package is visible (incl. split-screen/PiP/dialogs), screen reads,
 *      screenshots, taps, swipes, text inputs, and key injections are denied while safe escape
 *      commands (`home`, `back`, `stop_bg`, `session.close`, and `app.launch` to a non-blocked
 *      package) remain permitted.
 *   4. `CommandTrace` records only command name, ok flag, error code, duration, and timestamp
 *      (never screen text, typed input, passwords, or PII).
 */
final class OwnerPolicy {
    private static final Set<String> ESCAPE_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("home", "back", "stop_bg", "session.close"))
    );
    private static final Set<String> LAUNCH_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("launch", "app.launch"))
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
            this.cmd = sanitizeToken(cmd);
            this.ok = ok;
            this.errorCode = sanitizeToken(errorCode);
            this.durationMs = Math.max(0L, durationMs);
            this.tsMs = Math.max(0L, tsMs);
        }

        private static String sanitizeToken(String raw) {
            if (raw == null) {
                return "";
            }
            String trimmed = raw.trim();
            if (trimmed.length() > 64) {
                trimmed = trimmed.substring(0, 64);
            }
            StringBuilder out = new StringBuilder(trimmed.length());
            for (int i = 0; i < trimmed.length(); i++) {
                char ch = trimmed.charAt(i);
                if ((ch >= 'a' && ch <= 'z')
                        || (ch >= 'A' && ch <= 'Z')
                        || (ch >= '0' && ch <= '9')
                        || ch == '.' || ch == '_' || ch == '-' || ch == ':') {
                    out.append(ch);
                }
            }
            return out.toString();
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

    private static Set<String> normalizePackages(Collection<String> packages) {
        if (packages == null || packages.isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> out = new HashSet<>();
        for (String pkg : packages) {
            if (pkg == null) {
                continue;
            }
            String clean = pkg.trim().toLowerCase(Locale.ROOT);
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
     * Union-only exclusion list: remote callers may add exclusions, never drop owner-blocked apps.
     */
    Set<String> effectiveExcludedPackages(Collection<String> remoteExclude) {
        Set<String> merged = new HashSet<>(blockedPackages);
        if (remoteExclude != null) {
            for (String pkg : remoteExclude) {
                if (pkg == null) {
                    continue;
                }
                String clean = pkg.trim().toLowerCase(Locale.ROOT);
                if (!clean.isEmpty()) {
                    merged.add(clean);
                }
            }
        }
        return Collections.unmodifiableSet(merged);
    }

    boolean blocksAny(Collection<String> visiblePackages) {
        if (blockedPackages.isEmpty() || visiblePackages == null || visiblePackages.isEmpty()) {
            return false;
        }
        for (String pkg : visiblePackages) {
            if (pkg == null) {
                continue;
            }
            String clean = pkg.trim().toLowerCase(Locale.ROOT);
            if (blockedPackages.contains(clean)) {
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
        String normCmd = cmd == null ? "" : cmd.trim().toLowerCase(Locale.ROOT);
        if (normCmd.isEmpty()) {
            return Decision.deny("INVALID_COMMAND", "empty command");
        }
        if (ESCAPE_OPS.contains(normCmd)) {
            return Decision.allow();
        }
        if (paused) {
            return Decision.deny("OWNER_PAUSED", "policy paused by owner");
        }
        if (LAUNCH_OPS.contains(normCmd)) {
            String normTarget = targetPackage == null ? "" : targetPackage.trim().toLowerCase(Locale.ROOT);
            if (normTarget.isEmpty()) {
                return Decision.deny("BLOCKED_APP_TARGET", "launch target package missing");
            }
            if (blockedPackages.contains(normTarget)) {
                return Decision.deny("BLOCKED_APP_TARGET", "launch target is blocked by owner policy");
            }
            return Decision.allow();
        }
        if (blocksAny(visiblePackages)) {
            return Decision.deny("BLOCKED_APP_VISIBLE", "owner-blocked package visible on screen");
        }
        return Decision.allow();
    }
}
