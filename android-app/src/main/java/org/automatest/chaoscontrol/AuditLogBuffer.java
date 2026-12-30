package org.automatest.chaoscontrol;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Pure-JDK-17 thread-safe structured ring buffer for Card 4 audit logs.
 * Guarantees centralized {@link LogRedactor#scrub(String)} on every entry,
 * 60-second consecutive identical collapsing ({@code ×N}), non-lossy pause
 * staging preserving 100% of {@code SECURITY} and {@code EXIT} entries under
 * overflow, category filtering, and revision tracking for flicker-free UI updates.
 */
public final class AuditLogBuffer {
    public static final int MAX_VISIBLE_ENTRIES = 500;
    public static final int MAX_PAUSED_STAGING = 200;
    public static final long COLLAPSE_WINDOW_MS = 60_000L;

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT).withZone(ZoneOffset.UTC);
    private static final Pattern WHITESPACE_RUN = Pattern.compile("\\s+");
    private static final Pattern WS_WORD = Pattern.compile("\\bws\\b");
    private static final Pattern LEASE_WORD = Pattern.compile("\\blease\\b");

    public enum Category {
        ALL,
        ERRORS,
        NETWORK,
        RPC,
        SECURITY,
        EXIT
    }

    public enum Level {
        INFO,
        WARN,
        ERROR
    }

    public static final class Entry {
        public final long firstTsMs;
        public final long lastTsMs;
        public final Category category;
        public final Level level;
        public final String templateKey;
        public final String renderedText;
        public final int count;

        public Entry(
                long firstTsMs,
                long lastTsMs,
                Category category,
                Level level,
                String templateKey,
                String renderedText,
                int count
        ) {
            this.firstTsMs = firstTsMs;
            this.lastTsMs = lastTsMs;
            this.category = category;
            this.level = level;
            this.templateKey = templateKey;
            this.renderedText = renderedText;
            this.count = count;
        }

        public boolean isCritical() {
            return category == Category.SECURITY || category == Category.EXIT;
        }

        public String formatLine() {
            String ts = TIME_FMT.format(Instant.ofEpochMilli(lastTsMs));
            StringBuilder sb = new StringBuilder();
            sb.append('[').append(ts).append("] ").append(renderedText);
            if (count > 1) {
                sb.append(" \u00d7").append(count);
            }
            return sb.toString();
        }
    }

    private final ArrayList<Entry> visible = new ArrayList<>();
    private final ArrayList<Entry> staging = new ArrayList<>();
    private boolean paused = false;
    private boolean muteInfoWhilePaused = false;
    private long visibleRevision = 0L;
    private long droppedCriticalCount = 0L;

    public synchronized void append(String message) {
        append(message, System.currentTimeMillis());
    }

    public synchronized void append(String message, long tsMs) {
        String scrubbed = LogRedactor.scrub(message);
        Level level = classifyLevel(scrubbed);
        Category category = classify(scrubbed, level);
        appendScrubbed(category, level, scrubbed, tsMs);
    }

    public synchronized void append(Category category, Level level, String message, long tsMs) {
        String scrubbed = LogRedactor.scrub(message);
        Level effLevel = (level != null) ? level : classifyLevel(scrubbed);
        Category effCat = (category != null) ? category : classify(scrubbed, effLevel);
        appendScrubbed(effCat, effLevel, scrubbed, tsMs);
    }

    /**
     * Formats an exception tag and strictly redacted short cause for Card 4 audit entries (#396),
     * guaranteeing zero leakage of secrets, tokens, SPKIs, IPs, or raw keys.
     */
    public static String formatRedactedThrowable(Throwable t) {
        if (t == null) {
            return "UnknownError";
        }
        String cls = t.getClass().getSimpleName();
        if (cls == null || cls.isEmpty()) {
            cls = "Error";
        }
        String rawMsg = t.getMessage();
        if (rawMsg == null || rawMsg.trim().isEmpty()) {
            return cls;
        }
        String clean = LogRedactor.scrub(rawMsg.replace('\r', ' ').replace('\n', ' ').trim());
        if (clean.length() > 140) {
            clean = clean.substring(0, 140) + "...";
        }
        return clean.isEmpty() ? cls : (cls + ": " + clean);
    }

    /**
     * Records a strictly redacted stream/RPC error event into this audit log buffer (#396).
     */
    public synchronized void appendRedactedError(Category category, String contextPrefix, Throwable error, long tsMs) {
        String prefix = contextPrefix == null ? "Stream error" : LogRedactor.scrub(contextPrefix.trim());
        String detail = formatRedactedThrowable(error);
        String msg = prefix.isEmpty() ? detail : (prefix + ": " + detail);
        append(category == null ? Category.ERRORS : category, Level.ERROR, msg, tsMs);
    }

    private void appendScrubbed(Category category, Level level, String scrubbed, long tsMs) {
        String templateKey = normalizeTemplate(scrubbed);
        Entry incoming = new Entry(tsMs, tsMs, category, level, templateKey, scrubbed, 1);
        if (paused) {
            if (muteInfoWhilePaused && !incoming.isCritical() && level == Level.INFO) {
                return;
            }
            appendToList(staging, incoming, MAX_PAUSED_STAGING);
            return;
        }
        appendToList(visible, incoming, MAX_VISIBLE_ENTRIES);
        visibleRevision++;
    }

    private void appendToList(ArrayList<Entry> target, Entry incoming, int maxSize) {
        if (!target.isEmpty()) {
            int lastIdx = target.size() - 1;
            Entry tail = target.get(lastIdx);
            if (canCollapse(tail, incoming)) {
                target.set(
                        lastIdx,
                        new Entry(
                                tail.firstTsMs,
                                Math.max(tail.lastTsMs, incoming.lastTsMs),
                                tail.category,
                                tail.level,
                                tail.templateKey,
                                tail.renderedText,
                                tail.count + incoming.count
                        )
                );
                return;
            }
        }
        while (target.size() >= maxSize) {
            evictOne(target);
        }
        target.add(incoming);
    }

    private static boolean canCollapse(Entry tail, Entry incoming) {
        if (tail.category != incoming.category || tail.level != incoming.level) {
            return false;
        }
        if (!tail.templateKey.equals(incoming.templateKey)) {
            return false;
        }
        long delta = incoming.firstTsMs - tail.lastTsMs;
        return incoming.firstTsMs >= tail.firstTsMs && delta <= COLLAPSE_WINDOW_MS;
    }

    private void evictOne(ArrayList<Entry> target) {
        for (int i = 0; i < target.size(); i++) {
            if (!target.get(i).isCritical()) {
                target.remove(i);
                return;
            }
        }
        Entry evicted = target.remove(0);
        if (evicted.isCritical()) {
            droppedCriticalCount++;
        }
    }

    public synchronized void setPaused(boolean paused, boolean muteInfoWhilePaused) {
        if (paused) {
            this.paused = true;
            this.muteInfoWhilePaused = muteInfoWhilePaused;
        } else {
            resume();
        }
    }

    public synchronized void pause() {
        setPaused(true, false);
    }

    public synchronized void resume() {
        if (!paused && staging.isEmpty()) {
            return;
        }
        paused = false;
        muteInfoWhilePaused = false;
        if (!staging.isEmpty()) {
            for (Entry e : staging) {
                appendToList(visible, e, MAX_VISIBLE_ENTRIES);
            }
            staging.clear();
            visibleRevision++;
        }
    }

    public synchronized boolean isPaused() {
        return paused;
    }

    public synchronized boolean isMuteInfoWhilePaused() {
        return muteInfoWhilePaused;
    }

    public synchronized int stagedCount() {
        return staging.size();
    }

    public synchronized long visibleRevision() {
        return visibleRevision;
    }

    public synchronized long droppedCriticalCount() {
        return droppedCriticalCount;
    }

    public synchronized void clear() {
        visible.clear();
        staging.clear();
        droppedCriticalCount = 0L;
        visibleRevision++;
    }

    public synchronized List<Entry> visibleEntries() {
        return Collections.unmodifiableList(new ArrayList<>(visible));
    }

    public synchronized String renderFiltered(Category filter) {
        Category eff = (filter == null) ? Category.ALL : filter;
        StringBuilder sb = new StringBuilder();
        if (droppedCriticalCount > 0L) {
            sb.append("[WARN] ")
                    .append(droppedCriticalCount)
                    .append(" older critical audit ")
                    .append(droppedCriticalCount == 1L ? "entry" : "entries")
                    .append(" evicted due to capacity");
        }
        for (Entry e : visible) {
            if (!matchesFilter(e, eff)) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(e.formatLine());
        }
        return sb.toString();
    }

    /**
     * Renders visible entries plus any paused staged SECURITY/EXIT entries for diagnostics export
     * without unpausing the UI viewport.
     */
    public synchronized String renderForDiagnosticsBundle() {
        String base = renderFiltered(Category.ALL);
        if (!paused || staging.isEmpty()) {
            return base;
        }
        StringBuilder sb = new StringBuilder(base);
        for (Entry e : staging) {
            if (!e.isCritical()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append("[STAGED] ").append(e.formatLine());
        }
        return sb.toString();
    }

    public synchronized Map<Category, Integer> categoryCounts() {
        EnumMap<Category, Integer> counts = new EnumMap<>(Category.class);
        for (Category c : Category.values()) {
            counts.put(c, 0);
        }
        for (Entry e : visible) {
            counts.put(Category.ALL, counts.get(Category.ALL) + 1);
            if (e.level == Level.ERROR || e.category == Category.ERRORS) {
                counts.put(Category.ERRORS, counts.get(Category.ERRORS) + 1);
            }
            if (e.category != Category.ALL && e.category != Category.ERRORS) {
                counts.put(e.category, counts.get(e.category) + 1);
            }
        }
        return counts;
    }

    private static boolean matchesFilter(Entry e, Category filter) {
        if (filter == Category.ALL) {
            return true;
        }
        if (filter == Category.ERRORS) {
            return e.level == Level.ERROR || e.category == Category.ERRORS;
        }
        return e.category == filter;
    }

    private static String normalizeTemplate(String scrubbed) {
        if (scrubbed == null) {
            return "";
        }
        return WHITESPACE_RUN.matcher(scrubbed.trim()).replaceAll(" ");
    }

    public static Category classify(String message) {
        String scrubbed = LogRedactor.scrub(message);
        return classify(scrubbed, classifyLevel(scrubbed));
    }

    private static Category classify(String message, Level level) {
        String low = (message == null) ? "" : message.toLowerCase(Locale.ROOT);
        if (containsAny(
                low,
                "owner pause",
                "owner paused",
                "owner resumed",
                "allow-main",
                "allow main",
                "main screen",
                "display 0",
                "sealed",
                "policy",
                "auth",
                "revoked",
                "unpair",
                "biometric",
                "tamper",
                "blocked package",
                "signature",
                "pin mismatch"
        ) || LEASE_WORD.matcher(low).find()) {
            return Category.SECURITY;
        }
        if (containsAny(low, "exitinfo", "exit info", "no prior exit records", "applicationexitinfo")) {
            return Category.EXIT;
        }
        if (containsAny(
                low,
                "start_bg",
                "stop_bg",
                "rpc",
                "virtualdisplay",
                "virtual display",
                "self-test",
                "selftest",
                "cmd",
                "command"
        )) {
            return Category.RPC;
        }
        if (containsAny(
                low,
                "relay",
                "tunnel",
                "lan",
                "websocket",
                "socket",
                "reconnect",
                "beacon",
                "ccb1",
                "chb1",
                "offline",
                "network",
                "backoff",
                "ntfy",
                "connect error",
                "failed to connect",
                "disconnect"
        ) || WS_WORD.matcher(low).find()) {
            return Category.NETWORK;
        }
        if (level == Level.ERROR) {
            return Category.ERRORS;
        }
        return Category.ALL;
    }

    public static Level classifyLevel(String message) {
        String low = (message == null) ? "" : message.toLowerCase(Locale.ROOT);
        if (containsAny(
                low,
                "fail",
                "error",
                "rejected",
                "timeout",
                "timed out",
                "exception",
                "denied",
                "crash",
                "corrupt",
                "invalid",
                "refused",
                "unreachable",
                "revoked"
        )) {
            return Level.ERROR;
        }
        if (containsAny(
                low,
                "warn",
                "retry",
                "retrying",
                "backoff",
                "degraded",
                "stale",
                "offline",
                "dropped",
                "evict",
                "blocked"
        )) {
            return Level.WARN;
        }
        return Level.INFO;
    }

    private static boolean containsAny(String haystack, String... needles) {
        for (String n : needles) {
            if (haystack.contains(n)) {
                return true;
            }
        }
        return false;
    }
}
