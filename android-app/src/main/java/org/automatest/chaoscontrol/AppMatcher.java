package org.automatest.chaoscontrol;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure-JDK-17 fuzzy package/label matcher and dynamic launcher membership helper.
 * Zero hardcoded launcher substring lists; reuses SwipeValidator for gesture checks.
 * Zero android.* or org.json.* dependencies for direct JDK 17 compilation and testing.
 */
final class AppMatcher {
    private static final double MIN_MATCH_SCORE = 0.55;

    static final class Match {
        final String packageName;
        final String label;
        final double score;

        Match(String packageName, String label, double score) {
            this.packageName = packageName;
            this.label = label;
            this.score = score;
        }
    }

    private AppMatcher() {
    }

    static String normalize(String raw) {
        if (raw == null) {
            return "";
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder(lower.length());
        boolean prevSpace = false;
        for (int i = 0; i < lower.length(); i++) {
            char ch = lower.charAt(i);
            if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
                sb.append(ch);
                prevSpace = false;
            } else if (sb.length() > 0 && !prevSpace) {
                sb.append(' ');
                prevSpace = true;
            }
        }
        int len = sb.length();
        if (len > 0 && sb.charAt(len - 1) == ' ') {
            sb.deleteCharAt(len - 1);
        }
        return sb.toString();
    }

    static String bestMatchPackage(String query, Map<String, String> pkgToLabel) {
        List<Match> ranked = rankMatches(query, pkgToLabel, 1);
        return ranked.isEmpty() ? null : ranked.get(0).packageName;
    }

    static List<Match> rankMatches(String query, Map<String, String> pkgToLabel, int limit) {
        if (query == null || pkgToLabel == null || pkgToLabel.isEmpty() || limit <= 0) {
            return Collections.emptyList();
        }
        String rawQuery = query.trim().toLowerCase(Locale.ROOT);
        String normQuery = normalize(query);
        if (normQuery.isEmpty()) {
            return Collections.emptyList();
        }
        String compactQuery = normQuery.replace(" ", "");

        List<Match> matches = new ArrayList<>();
        for (Map.Entry<String, String> entry : pkgToLabel.entrySet()) {
            String pkg = entry.getKey() == null ? "" : entry.getKey().trim();
            if (pkg.isEmpty()) {
                continue;
            }
            String label = entry.getValue() == null ? "" : entry.getValue().trim();
            double score = computeScore(rawQuery, normQuery, compactQuery, pkg, label);
            if (score >= MIN_MATCH_SCORE) {
                matches.add(new Match(pkg, label, score));
            }
        }
        matches.sort((a, b) -> {
            int cmp = Double.compare(b.score, a.score);
            return cmp != 0 ? cmp : a.packageName.compareTo(b.packageName);
        });
        if (matches.size() > limit) {
            return Collections.unmodifiableList(new ArrayList<>(matches.subList(0, limit)));
        }
        return Collections.unmodifiableList(matches);
    }

    private static double computeScore(
            String rawQuery,
            String normQuery,
            String compactQuery,
            String pkg,
            String label
    ) {
        String pkgLow = pkg.toLowerCase(Locale.ROOT);
        if (pkgLow.equals(rawQuery)) {
            return 1.0;
        }
        String normLabel = normalize(label);
        String compactLabel = normLabel.replace(" ", "");
        if (!normLabel.isEmpty() && normLabel.equals(normQuery)) {
            return 0.99;
        }
        if (!compactLabel.isEmpty() && compactLabel.equals(compactQuery)) {
            return 0.97;
        }
        String normPkg = normalize(pkg);
        String lastSeg = pkgLow.contains(".") ? pkgLow.substring(pkgLow.lastIndexOf('.') + 1) : pkgLow;
        if (!normLabel.isEmpty() && normLabel.startsWith(normQuery)) {
            return 0.90;
        }
        if (lastSeg.equals(compactQuery)) {
            return 0.89;
        }
        if (!normLabel.isEmpty() && normLabel.contains(normQuery)) {
            return 0.82;
        }
        if (normPkg.contains(normQuery)) {
            return 0.78;
        }
        double bestSim = 0.0;
        if (!compactLabel.isEmpty()) {
            bestSim = Math.max(bestSim, similarity(compactQuery, compactLabel));
        }
        bestSim = Math.max(bestSim, similarity(compactQuery, lastSeg));
        bestSim = Math.max(bestSim, similarity(normQuery, normLabel));
        return bestSim;
    }

    static double similarity(String a, String b) {
        if (a == null || b == null || a.isEmpty() || b.isEmpty()) {
            return 0.0;
        }
        int maxLen = Math.max(a.length(), b.length());
        int dist = levenshtein(a, b);
        return 1.0 - ((double) dist / (double) maxLen);
    }

    private static int levenshtein(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] curr = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) {
            prev[j] = j;
        }
        for (int i = 1; i <= a.length(); i++) {
            curr[0] = i;
            char ca = a.charAt(i - 1);
            for (int j = 1; j <= b.length(); j++) {
                int cost = ca == b.charAt(j - 1) ? 0 : 1;
                curr[j] = Math.min(Math.min(curr[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] tmp = prev;
            prev = curr;
            curr = tmp;
        }
        return prev[b.length()];
    }

    /**
     * Dynamic launcher check against PackageManager-resolved CATEGORY_HOME packages.
     */
    static boolean isLauncherPackage(String pkg, Set<String> resolvedLauncherPackages) {
        if (pkg == null || resolvedLauncherPackages == null || resolvedLauncherPackages.isEmpty()) {
            return false;
        }
        String clean = pkg.trim().toLowerCase(Locale.ROOT);
        if (clean.isEmpty()) {
            return false;
        }
        Set<String> normalized = new HashSet<>(resolvedLauncherPackages.size());
        for (String p : resolvedLauncherPackages) {
            if (p != null) {
                String c = p.trim().toLowerCase(Locale.ROOT);
                if (!c.isEmpty()) {
                    normalized.add(c);
                }
            }
        }
        return normalized.contains(clean);
    }

    static String validateSwipe(Map<String, Object> step, String contextLabel) {
        return SwipeValidator.validateReadOnlySwipe(step, contextLabel);
    }
}
