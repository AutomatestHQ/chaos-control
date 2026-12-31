package org.automatest.chaoscontrol;

import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure-JDK UI accessibility node selector and tap-candidate ranker.
 *
 * <p>Kept free of Android SDK imports so both the Android APK build and zero-SDK
 * CI/unit suites exercise the exact production ranking logic (e.g., Samsung One UI
 * PackageInstaller where non-clickable title {@code "Update this app?"} precedes
 * clickable button {@code "Update"}).</p>
 */
final class UiNodeMatcher {
    private UiNodeMatcher() {}

    static Map<String, Object> findMatchingNode(
            List<Map<String, Object>> nodes,
            String text,
            String target,
            String contentDesc,
            String resourceId,
            String nodeRef,
            boolean forTap,
            boolean exactMatch) {
        String wantTextLow = safeTrim(text).toLowerCase(Locale.ROOT);
        String wantTarget = safeTrim(target);
        String wantTargetLow = wantTarget.toLowerCase(Locale.ROOT);
        String wantDescLow = safeTrim(contentDesc).toLowerCase(Locale.ROOT);
        String wantRes = safeTrim(resourceId);
        String wantRef = safeTrim(nodeRef);
        if (nodes == null || (wantTextLow.isEmpty() && wantTarget.isEmpty()
                && wantDescLow.isEmpty() && wantRes.isEmpty() && wantRef.isEmpty())) {
            return null;
        }
        Map<String, Object> best = null;
        int bestScore = -1;
        for (Map<String, Object> n : nodes) {
            if (n == null || Boolean.TRUE.equals(n.get("masked"))) continue;
            boolean isPw = Boolean.TRUE.equals(n.get("password"))
                    || Boolean.TRUE.equals(n.get("isPassword"))
                    || Boolean.TRUE.equals(n.get("is_password"))
                    || "password".equalsIgnoreCase(nodeStr(n, "input_type"));
            if (forTap && (isPw || Boolean.FALSE.equals(n.get("enabled")))) continue;
            String nRef = nodeStr(n, "ref");
            String nId = nodeStr(n, "id");
            String nResId = nodeStr(n, "resource_id");
            String nTextLow = isPw ? "" : nodeStr(n, "text").toLowerCase(Locale.ROOT);
            String nDesc = isPw ? "" : firstNonEmpty(
                    nodeStr(n, "desc"), nodeStr(n, "content_desc"), nodeStr(n, "contentDescription"));
            String nDescLow = nDesc.toLowerCase(Locale.ROOT);

            if (!wantRef.isEmpty() && !wantRef.equals(nRef)) continue;
            if (!wantRes.isEmpty()) {
                boolean qualified = wantRes.contains(":id/");
                boolean resMatch = qualified
                        ? nResId.equals(wantRes)
                        : (nId.equals(wantRes) || nResId.equals(wantRes) || nResId.endsWith(":id/" + wantRes));
                if (!resMatch) {
                    continue;
                }
            }
            if (!wantDescLow.isEmpty()) {
                boolean descMatched = exactMatch ? nDescLow.equals(wantDescLow) : nDescLow.contains(wantDescLow);
                if (!descMatched) continue;
            }
            if (!wantTextLow.isEmpty()) {
                boolean textMatched = exactMatch ? nTextLow.equals(wantTextLow) : nTextLow.contains(wantTextLow);
                if (!textMatched) continue;
            }
            if (!wantTarget.isEmpty()) {
                boolean tgtMatched = exactMatch
                        ? (nTextLow.equals(wantTargetLow)
                            || nDescLow.equals(wantTargetLow)
                            || nId.equalsIgnoreCase(wantTarget)
                            || nResId.equalsIgnoreCase(wantTarget)
                            || nRef.equals(wantTarget))
                        : (nTextLow.contains(wantTargetLow)
                            || nDescLow.contains(wantTargetLow)
                            || nId.toLowerCase(Locale.ROOT).contains(wantTargetLow)
                            || nResId.toLowerCase(Locale.ROOT).contains(wantTargetLow)
                            || nRef.equals(wantTarget));
                if (!tgtMatched) {
                    continue;
                }
            }
            if (!forTap && !exactMatch) {
                return n;
            }
            boolean isExact = (!wantTextLow.isEmpty() && nTextLow.equals(wantTextLow))
                    || (!wantDescLow.isEmpty() && nDescLow.equals(wantDescLow))
                    || (!wantRes.isEmpty() && (nResId.equals(wantRes) || nId.equals(wantRes)))
                    || (!wantRef.isEmpty() && nRef.equals(wantRef))
                    || (!wantTargetLow.isEmpty() && (nTextLow.equals(wantTargetLow)
                        || nDescLow.equals(wantTargetLow)
                        || nId.equalsIgnoreCase(wantTarget)
                        || nResId.equalsIgnoreCase(wantTarget)
                        || nRef.equals(wantTarget)));
            boolean isClickable = Boolean.TRUE.equals(n.get("clickable"));
            int score = (isExact ? 2 : 0) + (isClickable ? 1 : 0);
            if (score > bestScore) {
                bestScore = score;
                best = n;
                if (bestScore == 3) {
                    return best;
                }
            }
        }
        return best;
    }

    private static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }

    private static String nodeStr(Map<String, Object> node, String key) {
        Object v = node.get(key);
        return v instanceof String ? ((String) v).trim() : "";
    }

    private static String firstNonEmpty(String... vals) {
        for (String v : vals) {
            if (v != null && !v.isEmpty()) return v;
        }
        return "";
    }
}
