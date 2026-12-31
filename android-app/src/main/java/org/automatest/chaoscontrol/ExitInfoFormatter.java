package org.automatest.chaoscontrol;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-JDK-17 formatter for Android API 30-35 {@code ApplicationExitInfo} records.
 * Maps numeric reason and importance codes to readable labels, formats actual exit
 * timestamps with relative age, omits blank/null descriptions, scrubs non-blank
 * descriptions via {@link LogRedactor}, and deduplicates repeated taps.
 */
public final class ExitInfoFormatter {
    public static final int DEFAULT_MAX_RECORDS = 5;
    public static final String EMPTY_MESSAGE = "No prior exit records available";

    public static final class ExitRecord {
        public final long timestampMs;
        public final int reason;
        public final int status;
        public final int importance;
        public final long pssKb;
        public final long rssKb;
        public final String description;

        public ExitRecord(
                long timestampMs,
                int reason,
                int status,
                int importance,
                long pssKb,
                long rssKb,
                String description
        ) {
            this.timestampMs = timestampMs;
            this.reason = reason;
            this.status = status;
            this.importance = importance;
            this.pssKb = pssKb;
            this.rssKb = rssKb;
            this.description = description;
        }
    }

    private ExitInfoFormatter() {}

    public static String reasonName(int reason) {
        switch (reason) {
            case 0:
                return "UNKNOWN";
            case 1:
                return "EXIT_SELF";
            case 2:
                return "SIGNALED";
            case 3:
                return "LOW_MEMORY";
            case 4:
                return "CRASH";
            case 5:
                return "CRASH_NATIVE";
            case 6:
                return "ANR";
            case 7:
                return "INITIALIZATION_FAILURE";
            case 8:
                return "PERMISSION_CHANGE";
            case 9:
                return "EXCESSIVE_RESOURCE_USAGE";
            case 10:
                return "USER_REQUESTED";
            case 11:
                return "USER_STOPPED";
            case 12:
                return "DEPENDENCY_DIED";
            case 13:
                return "OTHER";
            case 14:
                return "FREEZER";
            case 15:
                return "PACKAGE_STATE_CHANGE";
            case 16:
                return "PACKAGE_UPDATED";
            default:
                return "UNKNOWN(" + reason + ")";
        }
    }

    public static String importanceName(int importance) {
        switch (importance) {
            case 100:
                return "FOREGROUND";
            case 125:
                return "FOREGROUND_SERVICE";
            case 200:
                return "VISIBLE";
            case 230:
                return "PERCEPTIBLE";
            case 300:
                return "SERVICE";
            case 400:
                return "CACHED";
            case 1000:
                return "GONE";
            default:
                return "IMP(" + importance + ")";
        }
    }

    public static String dedupKey(ExitRecord r) {
        return r.timestampMs + "|" + r.reason + "|" + r.status;
    }

    public static List<String> formatRecords(
            List<ExitRecord> records,
            long nowMs,
            Set<String> seenKeys
    ) {
        return formatRecords(records, nowMs, seenKeys, DEFAULT_MAX_RECORDS);
    }

    public static List<String> formatRecords(
            List<ExitRecord> records,
            long nowMs,
            Set<String> seenKeys,
            int maxRecords
    ) {
        if (records == null || records.isEmpty()) {
            return Collections.singletonList(EMPTY_MESSAGE);
        }
        int limit = maxRecords <= 0 ? DEFAULT_MAX_RECORDS : maxRecords;
        List<String> out = new ArrayList<>();
        int inspected = 0;
        for (ExitRecord r : records) {
            if (r == null) {
                continue;
            }
            if (inspected >= limit) {
                break;
            }
            inspected++;
            String key = dedupKey(r);
            if (seenKeys != null && !seenKeys.add(key)) {
                continue;
            }
            out.add(formatSingle(r, nowMs));
        }
        return out;
    }

    /**
     * Formats exit records for Diagnostics Bundle export without mutating UI {@code seenKeys}.
     */
    public static List<String> formatRecordsForBundle(
            List<ExitRecord> records,
            long nowMs,
            int maxRecords
    ) {
        return formatRecords(records, nowMs, new HashSet<>(), maxRecords);
    }

    private static String formatSingle(ExitRecord r, long nowMs) {
        String iso = Instant.ofEpochMilli(r.timestampMs).truncatedTo(ChronoUnit.SECONDS).toString();
        String age = formatRelativeAge(r.timestampMs, nowMs);
        StringBuilder sb = new StringBuilder();
        sb.append("ExitInfo: ")
                .append(iso)
                .append(" (")
                .append(age)
                .append(") reason=")
                .append(reasonName(r.reason))
                .append(" status=")
                .append(r.status);
        if (r.importance > 0) {
            sb.append(" importance=").append(importanceName(r.importance));
        }
        if (r.pssKb > 0) {
            sb.append(String.format(Locale.US, " PSS=%.1fMB", r.pssKb / 1024.0));
        }
        if (r.rssKb > 0) {
            sb.append(String.format(Locale.US, " RSS=%.1fMB", r.rssKb / 1024.0));
        }
        if (r.description != null) {
            String trimmed = r.description.trim();
            if (!trimmed.isEmpty() && !trimmed.equalsIgnoreCase("null")) {
                sb.append(" desc=").append(LogRedactor.scrub(trimmed));
            }
        }
        if (r.reason == 14) {
            sb.append(" hint=OEM_FREEZE_DETECTED");
        }
        return sb.toString();
    }

    /** Formats a redacted structured audit log line when OemFreezeGapDetector detects a >45s freeze gap (#405). */
    public static String formatOemFreezeAuditEntry(long gapMs, String oemLabel) {
        long secs = Math.max(0L, gapMs) / 1000L;
        String cleanOem = (oemLabel == null || oemLabel.trim().isEmpty())
                ? "Android"
                : LogRedactor.scrub(oemLabel.trim());
        return "OEM_FREEZE_DETECTED (" + cleanOem + "): heartbeat delayed " + secs
                + "s (>45s cgroup freeze gap); probing/reconnecting relay.";
    }

    private static String formatRelativeAge(long timestampMs, long nowMs) {
        long diffMs = Math.max(0L, nowMs - timestampMs);
        long secs = diffMs / 1000L;
        if (secs < 60L) {
            return secs + "s ago";
        }
        long mins = secs / 60L;
        if (mins < 60L) {
            return mins + "m ago";
        }
        long hours = mins / 60L;
        if (hours < 24L) {
            return hours + "h ago";
        }
        long days = hours / 24L;
        return days + "d ago";
    }
}
