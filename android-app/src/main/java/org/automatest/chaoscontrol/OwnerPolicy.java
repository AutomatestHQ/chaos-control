package org.automatest.chaoscontrol;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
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
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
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
    private static final Pattern STREAM_LEASE_ID_RE =
            Pattern.compile("^[A-Za-z0-9._:-]{4,128}$");
    private static final Pattern HEX64_RE =
            Pattern.compile("^[0-9a-f]{64}$");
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
        boolean visEmpty = (visiblePackages == null || visiblePackages.isEmpty());
        if (!blockedPackages.isEmpty() && visEmpty) {
            if (isStreamLifecycleMetadataExempt(normCmd)) {
                return Decision.allow();
            }
            return Decision.deny("UNKNOWN_VISIBLE_PACKAGES", "visible packages unknown under owner policy");
        }
        if (blocksAny(visiblePackages)) {
            return Decision.deny("BLOCKED_APP_VISIBLE", "owner-blocked package visible on screen");
        }
        return Decision.allow();
    }

    /**
     * Stream lifecycle metadata checks (`stream.start`, `stream.stop`, `stream.status`) are exempted
     * from empty-display `UNKNOWN_VISIBLE_PACKAGES` denial (#402) so mirroring can initialize before
     * any app is visible, while still failing closed if any blocked package IS visible or on frame/input.
     */
    static boolean isStreamLifecycleMetadataExempt(String cmd) {
        if (cmd == null) {
            return false;
        }
        String norm = cmd.trim().toLowerCase(Locale.ROOT);
        return "stream.start".equals(norm) || "stream.stop".equals(norm) || "stream.status".equals(norm);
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

    /**
     * Validates structured CampaignApprovalLease fields for internal stream control checks beyond
     * bare boolean/object-presence checks (#311).
     */
    static boolean isValidStreamLeaseFields(
            String campaignId,
            String planDigestSha256,
            String stepsSha256,
            long maxApprovalBudget,
            long approvalsConsumed,
            String midRunPolicy,
            String postRunPolicy,
            String unexpectedPolicy,
            long issuedAtMs,
            long expiresAtMs,
            long maxTtlMs,
            int waveIndex,
            int maxWaves,
            long nowMs
    ) {
        if (campaignId == null || !STREAM_LEASE_ID_RE.matcher(campaignId.trim()).matches()) {
            return false;
        }
        String normPlan = planDigestSha256 == null ? "" : planDigestSha256.trim().toLowerCase(Locale.ROOT);
        if (!HEX64_RE.matcher(normPlan).matches()) {
            return false;
        }
        String normSteps = stepsSha256 == null ? "" : stepsSha256.trim().toLowerCase(Locale.ROOT);
        if (!HEX64_RE.matcher(normSteps).matches()) {
            return false;
        }
        if (maxApprovalBudget != 1L || approvalsConsumed != 1L) {
            return false;
        }
        if (!"FORBIDDEN".equals(midRunPolicy)
                || !"FORBIDDEN".equals(postRunPolicy)
                || !"SKIP_AND_DEFER_TO_END_REPORT".equals(unexpectedPolicy)) {
            return false;
        }
        if (issuedAtMs < 0L || expiresAtMs <= issuedAtMs || issuedAtMs > nowMs + 30_000L) {
            return false;
        }
        long ttl = expiresAtMs - issuedAtMs;
        if (ttl > maxTtlMs || nowMs > expiresAtMs) {
            return false;
        }
        return waveIndex >= 0 && maxWaves >= 1 && waveIndex < maxWaves;
    }

    /**
     * Parses a stream {@code display_id} value (integer {@code 0}, {@code 1}, ... or canonical
     * string {@code "display-0"}, {@code "display-1"}, {@code "0"}) into a non-negative integer
     * display ID, or {@code -1} when absent or invalid (#396).
     */
    static int parseStreamDisplayId(Object raw) {
        if (raw == null) {
            return -1;
        }
        if (raw instanceof Number) {
            if (raw instanceof Float || raw instanceof Double) {
                double d = ((Number) raw).doubleValue();
                if (!Double.isFinite(d) || d < 0.0 || d > 65535.0 || d != Math.rint(d)) {
                    return -1;
                }
                return Math.toIntExact(Math.round(d));
            }
            long v = ((Number) raw).longValue();
            if (v < 0L || v > 65535L) {
                return -1;
            }
            return Math.toIntExact(v);
        }
        if (raw instanceof String) {
            String s = ((String) raw).trim().toLowerCase(Locale.ROOT);
            if (s.startsWith("display-")) {
                s = s.substring("display-".length()).trim();
            }
            if (s.isEmpty() || s.length() > 5) {
                return -1;
            }
            for (int i = 0; i < s.length(); i++) {
                char ch = s.charAt(i);
                if (ch < '0' || ch > '9') {
                    return -1;
                }
            }
            int v = Integer.parseInt(s);
            return (v >= 0 && v <= 65535) ? v : -1;
        }
        return -1;
    }

    /**
     * Resolves an incoming stream {@code display_id} for an Android host (#396):
     * default viewer string {@code "display-0"} under {@code screen="background"} maps to
     * {@code -1} so {@code ChaosBgUserService} captures/injects on the isolated background
     * VirtualDisplay instead of hitting Display-0 {@code MAIN_DISPLAY_LOCKED} / screenshot restrictions.
     * Explicit {@code screen="main"} or {@code execution_surface="foreground"} preserves {@code 0}.
     */
    static int parseStreamDisplayIdForAndroidHost(Object raw, String screen, String executionSurface) {
        int parsed = parseStreamDisplayId(raw);
        if (parsed != 0) {
            return parsed;
        }
        String normScreen = screen == null ? "background" : screen.trim().toLowerCase(Locale.ROOT);
        String normSurface = executionSurface == null ? "" : executionSurface.trim().toLowerCase(Locale.ROOT);
        if ("main".equals(normScreen) || "foreground".equals(normSurface)) {
            return 0;
        }
        return -1;
    }

    /**
     * Exact-match targeting check for incoming stream host control commands (#311).
     * Never uses substring `.contains(...)` matching against SPKI prefixes.
     */
    static boolean isStreamHostTargetedAtSelf(
            String hostTarget,
            String localNick,
            String localSpkiSha256,
            String activeRelayDeviceId
    ) {
        String target = hostTarget == null ? "" : hostTarget.trim();
        if (target.isEmpty()) {
            return false;
        }
        String activeDid = activeRelayDeviceId == null ? "" : activeRelayDeviceId.trim();
        if (!activeDid.isEmpty() && target.equals(activeDid)) {
            return true;
        }
        if (activeDid.isEmpty() && "mobile".equals(target)) {
            return true;
        }
        String nick = localNick == null ? "" : localNick.trim().toLowerCase(Locale.ROOT);
        if (!nick.isEmpty()
                && (target.equalsIgnoreCase(nick)
                        || target.equalsIgnoreCase("slot:mobile:" + nick)
                        || target.equalsIgnoreCase("mobile:" + nick))) {
            return true;
        }
        String spki = localSpkiSha256 == null ? "" : localSpkiSha256.trim().toLowerCase(Locale.ROOT);
        if (HEX64_RE.matcher(spki).matches()) {
            String canonicalDid = "dev-android-" + spki.substring(0, 12);
            if (target.equals(canonicalDid) || target.equalsIgnoreCase(spki)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Resolves the authoritative relay-bound host identifier from outer envelope fields,
     * rejecting spoofed or contradictory `payload.host_device_id` values (#311).
     */
    static String resolveAuthoritativeStreamHost(String outerSrc, String outerHost, String payloadHost) {
        String oSrc = outerSrc == null ? "" : outerSrc.trim();
        String oHost = outerHost == null ? "" : outerHost.trim();
        String pHost = payloadHost == null ? "" : payloadHost.trim();
        String authoritative = !oSrc.isEmpty() ? oSrc : oHost;
        if (authoritative.isEmpty()) {
            return "";
        }
        if (!oSrc.isEmpty() && !oHost.isEmpty() && !oSrc.equals(oHost)) {
            return "";
        }
        if (!pHost.isEmpty() && !pHost.equals(authoritative)) {
            return "";
        }
        return authoritative;
    }

    /**
     * Exact host attribution check for LiveScreenMirrorActivity stream messages (#311).
     */
    static boolean isMatchingStreamHost(String msgHost, String targetDeviceId, String targetNickname) {
        String host = msgHost == null ? "" : msgHost.trim();
        if (host.isEmpty()) {
            return false;
        }
        String tId = targetDeviceId == null ? "" : targetDeviceId.trim();
        String tNick = targetNickname == null ? "" : targetNickname.trim();
        return (!tId.isEmpty() && host.equals(tId))
                || (!tNick.isEmpty() && host.equals(tNick));
    }

    /**
     * Returns true strictly for relay-originated fail-closed {@code file.response} error frames
     * where all three host attribution headers are absent (never contradictory/spoofed),
     * {@code payload.ok} is explicitly {@code false}, and {@code request_id} matches an in-flight RPC.
     */
    static boolean isRelayOriginatedFileError(
            String outerSrc,
            String outerHost,
            String payloadHost,
            boolean hasExplicitOkFalse,
            String reqId,
            boolean hasPendingRequest
    ) {
        String oSrc = outerSrc == null ? "" : outerSrc.trim();
        String oHost = outerHost == null ? "" : outerHost.trim();
        String pHost = payloadHost == null ? "" : payloadHost.trim();
        String cleanReqId = reqId == null ? "" : reqId.trim();
        return oSrc.isEmpty()
                && oHost.isEmpty()
                && pHost.isEmpty()
                && hasExplicitOkFalse
                && !cleanReqId.isEmpty()
                && hasPendingRequest;
    }

    /**
     * Only decode image frames from `stream.frame` messages emitted by the active target host (#311).
     */
    static boolean shouldDecodeStreamFrame(
            String msgType,
            String msgHost,
            String targetDeviceId,
            String targetNickname
    ) {
        return "stream.frame".equals(msgType)
                && isMatchingStreamHost(msgHost, targetDeviceId, targetNickname);
    }

    static void destroyProcessTreeForcibly(Process proc) {
        if (proc == null) {
            return;
        }
        // Reflectively invoke Java 9+ / Android 13+ Process.descendants() to reap child trees (e.g. sh -> sleep)
        // without breaking compilation or runtime on older Android API levels.
        try {
            java.lang.reflect.Method descMethod = Process.class.getMethod("descendants");
            Object streamObj = descMethod.invoke(proc);
            if (streamObj instanceof java.util.stream.Stream) {
                try (java.util.stream.Stream<?> s = (java.util.stream.Stream<?>) streamObj) {
                    s.forEach(handle -> {
                        if (handle != null) {
                            try {
                                handle.getClass().getMethod("destroyForcibly").invoke(handle);
                            } catch (Throwable ignored) {
                            }
                        }
                    });
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            proc.destroyForcibly();
        } catch (Throwable ignored) {
        }
    }

    /**
     * Runs a local shell child process with a daemon stdout reader thread and concurrent timeout
     * that forcibly terminates silent hanging children (and descendants) blocking stdout reads
     * and bounds captured output to `maxOutputChars` (#311).
     */
    static String runProcessWithBoundedOutputAndTimeout(
            ProcessBuilder pb,
            long timeoutMs,
            int maxOutputChars,
            AtomicReference<Process> activeProcessRef
    ) {
        Process proc = null;
        InputStream stdoutRef = null;
        Thread readerThread = null;
        final AtomicBoolean timedOut = new AtomicBoolean(false);
        final AtomicBoolean truncated = new AtomicBoolean(false);
        final AtomicReference<Throwable> readError = new AtomicReference<>(null);
        final long effTimeoutMs = Math.max(50L, timeoutMs);
        final int effMaxChars = Math.max(64, maxOutputChars);
        final long timeoutSecsLabel = Math.max(1L, (effTimeoutMs + 999L) / 1000L);
        final Object sbLock = new Object();
        final StringBuilder sb = new StringBuilder();
        try {
            proc = pb.redirectErrorStream(true).start();
            final Process started = proc;
            if (activeProcessRef != null) {
                activeProcessRef.set(started);
            }
            if (Thread.currentThread().isInterrupted()) {
                destroyProcessTreeForcibly(started);
                return "[error] Interrupted";
            }
            final InputStream stdout = started.getInputStream();
            stdoutRef = stdout;
            final long deadlineMs = System.currentTimeMillis() + effTimeoutMs;

            readerThread = new Thread(() -> {
                try (InputStreamReader isr = new InputStreamReader(stdout, StandardCharsets.UTF_8)) {
                    char[] buf = new char[2048];
                    int n;
                    while (!timedOut.get() && !Thread.currentThread().isInterrupted() && (n = isr.read(buf)) != -1) {
                        boolean hitCap = false;
                        synchronized (sbLock) {
                            int remaining = effMaxChars - sb.length();
                            if (remaining <= 0) {
                                hitCap = true;
                            } else if (n > remaining) {
                                sb.append(buf, 0, remaining);
                                hitCap = true;
                            } else {
                                sb.append(buf, 0, n);
                            }
                        }
                        if (hitCap) {
                            truncated.set(true);
                            destroyProcessTreeForcibly(started);
                            break;
                        }
                    }
                } catch (IOException ioe) {
                    if (!timedOut.get() && !truncated.get()) {
                        readError.set(ioe);
                    }
                } catch (Throwable t) {
                    if (!timedOut.get() && !truncated.get()) {
                        readError.set(t);
                    }
                }
            }, "chaos-local-shell-reader");
            readerThread.setDaemon(true);
            readerThread.start();

            readerThread.join(effTimeoutMs);
            if (readerThread.isAlive()) {
                timedOut.set(true);
                destroyProcessTreeForcibly(started);
                try {
                    stdout.close();
                } catch (Throwable ignored) {
                }
                readerThread.interrupt();
                readerThread.join(250L);
            }

            final String captured;
            synchronized (sbLock) {
                captured = sb.toString();
            }
            if (truncated.get()) {
                destroyProcessTreeForcibly(started);
                started.waitFor(2L, TimeUnit.SECONDS);
                return captured + "\n[sh output capped at " + effMaxChars + " chars; process terminated]";
            }
            if (timedOut.get()) {
                started.waitFor(2L, TimeUnit.SECONDS);
                return captured + "\n[sh timeout after " + timeoutSecsLabel + "s; process terminated]";
            }
            Throwable err = readError.get();
            if (err != null) {
                destroyProcessTreeForcibly(started);
                return "[error] " + err.getMessage();
            }
            long waitRemainingMs = Math.max(1L, deadlineMs - System.currentTimeMillis());
            boolean finished = started.waitFor(waitRemainingMs, TimeUnit.MILLISECONDS);
            if (!finished) {
                timedOut.set(true);
                destroyProcessTreeForcibly(started);
                started.waitFor(2L, TimeUnit.SECONDS);
                return captured + "\n[sh timeout after " + timeoutSecsLabel + "s; process terminated]";
            }
            return captured + "\n[sh exit=" + started.exitValue() + "]";
        } catch (Throwable t) {
            timedOut.set(true);
            destroyProcessTreeForcibly(proc);
            if (stdoutRef != null) {
                try {
                    stdoutRef.close();
                } catch (Throwable ignored) {
                }
            }
            if (readerThread != null) {
                readerThread.interrupt();
            }
            return "[error] " + t.getMessage();
        } finally {
            if (activeProcessRef != null) {
                activeProcessRef.compareAndSet(proc, null);
            }
        }
    }

    /**
     * Pure-JDK-17 identity matcher for {@code MainActivity.isSelfMobileSnapshotEntry}:
     * rejects split-identity conflicts (subslot match with disagreeing SPKI) and supports
     * SPKI matching even when {@code subslot_device_id} is omitted on the snapshot entry.
     */
    static boolean isSelfMobileSnapshotEntry(
            String localNickname,
            String localSubslotId,
            String localSpkiSha256,
            String entryNickname,
            String entryDeviceId,
            String entrySubslotId,
            String entrySpkiSha256
    ) {
        String myNick = localNickname == null ? "" : localNickname.trim().toLowerCase(Locale.ROOT);
        String mySub = localSubslotId == null ? "" : localSubslotId.trim();
        String mySpki = localSpkiSha256 == null ? "" : localSpkiSha256.trim().toLowerCase(Locale.ROOT);

        String eNick = entryNickname == null ? "" : entryNickname.trim().toLowerCase(Locale.ROOT);
        String eDevId = entryDeviceId == null ? "" : entryDeviceId.trim();
        String eSub = entrySubslotId == null ? "" : entrySubslotId.trim();
        String eSpki = entrySpkiSha256 == null ? "" : entrySpkiSha256.trim().toLowerCase(Locale.ROOT);

        if (!eSub.isEmpty()) {
            if (mySub.isEmpty() || !mySub.equals(eSub)) {
                return false;
            }
        }
        if (!eSpki.isEmpty()) {
            if (mySpki.isEmpty() || !mySpki.equals(eSpki)) {
                return false;
            }
        }

        boolean subslotMatched = !mySub.isEmpty() && (mySub.equals(eSub) || mySub.equals(eDevId));
        boolean spkiMatched = !mySpki.isEmpty() && mySpki.equals(eSpki);
        if (subslotMatched || spkiMatched) {
            return true;
        }
        if (!eSub.isEmpty() || !eSpki.isEmpty()) {
            return false;
        }
        return !myNick.isEmpty() && !eNick.isEmpty() && myNick.equals(eNick);
    }

    /**
     * Guards the {@code mobileCount == 1} fallback in {@code MainActivity.applyDevicesSnapshotFromJson}
     * (#380) so neither a secondary mobile with a non-default configured nickname nor a primary mobile
     * is overwritten by a single-mobile snapshot belonging to a different mobile device.
     */
    static boolean shouldAdoptSingleMobileFallback(
            String localNickname,
            String localSubslotId,
            String localSpkiSha256,
            String localHardwareModel,
            String entryNickname,
            String entryDeviceId,
            String entrySubslotId,
            String entrySpkiSha256
    ) {
        String myNick = localNickname == null ? "" : localNickname.trim().toLowerCase(Locale.ROOT);
        String mySub = localSubslotId == null ? "" : localSubslotId.trim();
        String mySpki = localSpkiSha256 == null ? "" : localSpkiSha256.trim().toLowerCase(Locale.ROOT);
        String myHw = localHardwareModel == null ? "" : localHardwareModel.trim().toLowerCase(Locale.ROOT);

        String eNick = entryNickname == null ? "" : entryNickname.trim().toLowerCase(Locale.ROOT);
        String eDevId = entryDeviceId == null ? "" : entryDeviceId.trim();
        String eDevIdLower = eDevId.toLowerCase(Locale.ROOT);
        String eSub = entrySubslotId == null ? "" : entrySubslotId.trim();
        String eSpki = entrySpkiSha256 == null ? "" : entrySpkiSha256.trim().toLowerCase(Locale.ROOT);

        boolean subslotMatched = false;
        if (!eSub.isEmpty()) {
            if (mySub.isEmpty() || !mySub.equals(eSub)) {
                return false;
            }
            subslotMatched = true;
        }
        boolean spkiMatched = false;
        if (!eSpki.isEmpty()) {
            if (mySpki.isEmpty() || !mySpki.equals(eSpki)) {
                return false;
            }
            spkiMatched = true;
        }
        if (subslotMatched || spkiMatched) {
            return true;
        }

        if (!mySub.isEmpty() && !eDevId.isEmpty() && mySub.equals(eDevId)) {
            return true;
        }

        if (mySub.isEmpty() && mySpki.isEmpty() && !myHw.isEmpty() && myHw.equals(eDevIdLower)) {
            return true;
        }

        if (!myNick.isEmpty() && !eNick.isEmpty() && myNick.equals(eNick)) {
            return true;
        }

        // Without positive subslot/SPKI/hardware-model proof or an identical nickname,
        // only allow fallback when local identity and nickname are completely unconfigured.
        return myNick.isEmpty() && mySub.isEmpty() && mySpki.isEmpty();
    }
}
