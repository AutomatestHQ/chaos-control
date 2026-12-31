package org.automatest.chaoscontrol;

import java.time.DateTimeException;
import java.time.LocalDate;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-JDK formatter for Settings/About commit-derived CalVer display under Caliber v2.1
 * typography ({@code 14sp} title / {@code 12.5sp} version badge / {@code 11sp} metadata).
 */
public final class AboutVersionFormatter {
    public static final float TITLE_SP = 14f;
    public static final float BODY_SP = 12.5f;
    public static final float META_SP = 11f;
    public static final int MAX_INDEX_PER_DAY = 999;

    private static final Pattern CALVER_PATTERN =
            Pattern.compile("^([1-9]\\d*)\\.(\\d{4})(\\d{2})(\\d{2})\\.(0|[1-9]\\d*)$");

    private AboutVersionFormatter() {}

    private static String stripLeadingV(String raw) {
        String clean = raw == null ? "" : raw.trim();
        if (clean.length() > 1 && (clean.charAt(0) == 'v' || clean.charAt(0) == 'V')) {
            return clean.substring(1).trim();
        }
        return clean;
    }

    /**
     * Format installed package {@code versionName (versionCode)} cleanly for About display.
     */
    public static String formatVersionBadge(String versionName, long versionCode) {
        String cleanName = stripLeadingV(versionName);
        if (cleanName.isEmpty()) {
            cleanName = "unknown";
        }
        long safeCode = Math.max(0L, versionCode);
        return String.format(Locale.ROOT, "%s (%d)", cleanName, safeCode);
    }

    /**
     * True when {@code versionName} matches commit-derived CalVer {@code <MAJOR>.<YYYYMMDD>.<INDEX>}
     * with a valid calendar date and {@code 0 <= INDEX <= 999}.
     */
    public static boolean isCalVer(String versionName) {
        String clean = stripLeadingV(versionName);
        Matcher m = CALVER_PATTERN.matcher(clean);
        if (!m.matches()) {
            return false;
        }
        try {
            int year = Integer.parseInt(m.group(2));
            int month = Integer.parseInt(m.group(3));
            int day = Integer.parseInt(m.group(4));
            int index = Integer.parseInt(m.group(5));
            if (index < 0 || index > MAX_INDEX_PER_DAY) {
                return false;
            }
            LocalDate.of(year, month, day);
            return true;
        } catch (NumberFormatException | DateTimeException e) {
            return false;
        }
    }

    /**
     * Concise sealing & provenance subtitle for Settings/About under Caliber v2.1 11sp metadata.
     */
    public static String formatSealingSummary(boolean sealedMode, String deviceNickname) {
        String cleanNick = deviceNickname == null ? "" : deviceNickname.trim();
        if (sealedMode) {
            return cleanNick.isEmpty()
                    ? "Sealed Release \u00b7 Automatest Chaos Control"
                    : "Sealed Release \u00b7 " + cleanNick + " \u00b7 Automatest Chaos Control";
        }
        return "Unsealed Template \u00b7 Automatest Chaos Control";
    }
}
