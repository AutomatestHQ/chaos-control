package org.automatest.chaoscontrol;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure-JDK-17 Chrome VirtualDisplay helper for active-tab reuse, edge-to-edge gesture-inset
 * toolbar clamping, and Desktop-site state detection (#281).
 *
 * Zero `android.*` or `org.json.*` compile-time dependencies so all logic is verified under
 * pure JDK 17 (`javac --release 17`) as well as Android API 31-35+.
 */
public final class ChromeVirtualDisplayHelper {

    public static final String EXTRA_APPLICATION_ID = "com.android.browser.application_id";
    public static final String CHROME_VD_APPLICATION_ID = "org.automatest.chaoscontrol.vd";
    public static final int DEFAULT_GESTURE_INSET_DP = 33;
    public static final int DEFAULT_TOOLBAR_SAFETY_MARGIN_DP = 10;

    public static final Set<String> CHROME_PACKAGES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "com.android.chrome",
                    "com.chrome.beta",
                    "com.chrome.dev",
                    "com.chrome.canary",
                    "org.chromium.chrome"
            ))
    );

    public static final Set<String> ALLOWED_CHROME_ACTIONS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "reload",
                    "tab_switcher",
                    "menu",
                    "focus_url_bar",
                    "desktop_site_status",
                    "desktop_site_toggle",
                    "desktop_site_enable",
                    "desktop_site_disable"
            ))
    );

    private ChromeVirtualDisplayHelper() {}

    public static boolean isChromePackage(String pkg) {
        if (pkg == null) {
            return false;
        }
        String clean = pkg.trim().toLowerCase(Locale.ROOT);
        int slash = clean.indexOf('/');
        if (slash >= 0) {
            clean = clean.substring(0, slash);
        }
        return CHROME_PACKAGES.contains(clean);
    }

    public static boolean isHttpOrHttpsUri(String uri) {
        if (uri == null) {
            return false;
        }
        String low = uri.trim().toLowerCase(Locale.ROOT);
        return low.startsWith("http://") || low.startsWith("https://");
    }

    public static int defaultBottomGestureInsetPx(int dpi) {
        int safeDpi = Math.max(120, Math.min(800, dpi));
        return Math.round(DEFAULT_GESTURE_INSET_DP * (safeDpi / 160.0f));
    }

    public static int defaultSafetyMarginPx(int dpi) {
        int safeDpi = Math.max(120, Math.min(800, dpi));
        return Math.round(DEFAULT_TOOLBAR_SAFETY_MARGIN_DP * (safeDpi / 160.0f));
    }

    /**
     * Clamp a bottom-toolbar tap coordinate out of the Android edge-to-edge gesture navigation
     * inset zone while leaving non-edge coordinates untouched.
     */
    public static int clampInsetSafeY(
            int requestedY,
            int displayHeightPx,
            int bottomInsetPx,
            int topInsetPx,
            int safetyMarginPx
    ) {
        if (displayHeightPx <= 0) {
            return Math.max(0, requestedY);
        }
        int safeTop = Math.max(0, Math.min(displayHeightPx - 1, topInsetPx));
        int clamped = Math.max(safeTop, Math.min(displayHeightPx - 1, requestedY));
        int safeBottomInset = Math.max(0, bottomInsetPx);
        int safeMargin = Math.max(0, safetyMarginPx);
        int maxSafeY = Math.max(safeTop, displayHeightPx - safeBottomInset - safeMargin);
        if (clamped > maxSafeY) {
            return maxSafeY;
        }
        return clamped;
    }

    /**
     * Inspect compact accessibility tree nodes to determine Chrome's `Desktop site` checkbox state.
     * Returns {@code Boolean.TRUE} / {@code Boolean.FALSE} if found, or {@code null} if not visible.
     */
    public static Boolean detectDesktopSiteStateFromNodes(List<Map<String, Object>> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return null;
        }
        for (Map<String, Object> node : nodes) {
            if (node == null) {
                continue;
            }
            if (matchesDesktopSiteNode(node)) {
                Object checked = node.get("checked");
                if (checked instanceof Boolean) {
                    return (Boolean) checked;
                }
                Object selected = node.get("selected");
                if (selected instanceof Boolean) {
                    return (Boolean) selected;
                }
            }
        }
        return null;
    }

    public static boolean isDesktopSiteMenuVisible(List<Map<String, Object>> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return false;
        }
        for (Map<String, Object> node : nodes) {
            if (node != null && matchesDesktopSiteNode(node)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isChromeOverflowMenuVisible(List<Map<String, Object>> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return false;
        }
        for (Map<String, Object> node : nodes) {
            if (node == null) {
                continue;
            }
            if (matchesDesktopSiteNode(node)) {
                return true;
            }
            String rid = strLower(node.get("id"));
            if (rid.isEmpty()) {
                rid = strLower(node.get("resource_id"));
            }
            if (rid.contains("app_menu_list")
                    || rid.endsWith(":id/menu_list")
                    || "menu_list".equals(rid)
                    || rid.contains("new_incognito_tab_menu_id")
                    || rid.contains("new_tab_menu_id")
                    || rid.contains("downloads_menu_id")
                    || rid.contains("open_history_menu_id")
                    || rid.contains("all_bookmarks_menu_id")
                    || rid.contains("preferences_id")) {
                return true;
            }
        }
        return false;
    }

    public static boolean matchesDesktopSiteNode(Map<String, Object> node) {
        if (node == null) {
            return false;
        }
        String rid = strLower(node.get("id"));
        if (rid.isEmpty()) {
            rid = strLower(node.get("resource_id"));
        }
        String text = strLower(node.get("text"));
        String desc = strLower(node.get("desc"));
        return rid.contains("request_desktop_site")
                || text.contains("desktop site")
                || desc.contains("desktop site");
    }

    /**
     * Find a Chrome toolbar or menu target center `[x, y]` from accessibility tree nodes,
     * clamping `y` cleanly outside the bottom gesture navigation inset.
     * Returns {@code null} if no matching node is present in the tree.
     */
    public static int[] findToolbarNodeCenter(
            List<Map<String, Object>> nodes,
            String targetKind,
            int displayHeightPx,
            int bottomInsetPx,
            int topInsetPx,
            int safetyMarginPx
    ) {
        if (nodes == null || nodes.isEmpty() || targetKind == null) {
            return null;
        }
        String kind = targetKind.trim().toLowerCase(Locale.ROOT);
        for (Map<String, Object> node : nodes) {
            if (node == null) {
                continue;
            }
            String rid = strLower(node.get("id"));
            if (rid.isEmpty()) {
                rid = strLower(node.get("resource_id"));
            }
            String text = strLower(node.get("text"));
            String desc = strLower(node.get("desc"));
            boolean matched = false;
            if ("tab_switcher".equals(kind)) {
                matched = rid.contains("tab_switcher")
                        || desc.contains("switch or close tabs")
                        || desc.contains("open tabs");
            } else if ("menu".equals(kind)) {
                matched = rid.endsWith(":id/menu_button")
                        || rid.contains("menu_button")
                        || desc.contains("more options")
                        || desc.contains("customize and control");
            } else if ("url_bar".equals(kind)) {
                matched = rid.endsWith(":id/url_bar")
                        || rid.contains("url_bar")
                        || desc.contains("search or type");
            } else if ("desktop_site".equals(kind)) {
                matched = matchesDesktopSiteNode(node);
            }
            if (!matched) {
                continue;
            }
            int[] bounds = extractBounds(node.get("bounds"));
            if (bounds != null) {
                int cx = (bounds[0] + bounds[2]) / 2;
                int cy = (bounds[1] + bounds[3]) / 2;
                int safeY = clampInsetSafeY(cy, displayHeightPx, bottomInsetPx, topInsetPx, safetyMarginPx);
                return new int[]{cx, safeY};
            }
        }
        return null;
    }

    /**
     * Compute fallback inset-safe coordinates when Chrome's accessibility tree collapses bottom
     * toolbar buttons into a single `toolbar_progress_bar_container` wrapper.
     */
    public static int[] fallbackToolbarTarget(
            String targetKind,
            int displayWidthPx,
            int displayHeightPx,
            int bottomInsetPx,
            int topInsetPx,
            int safetyMarginPx
    ) {
        int safeW = Math.max(1, displayWidthPx);
        int safeH = Math.max(1, displayHeightPx);
        String kind = targetKind == null ? "" : targetKind.trim().toLowerCase(Locale.ROOT);
        int safeBottomY = clampInsetSafeY(safeH - 1, safeH, bottomInsetPx, topInsetPx, safetyMarginPx);
        int safeTopY = Math.min(safeH - 1, Math.max(topInsetPx + 48, Math.round(safeH * 0.055f)));
        if ("tab_switcher".equals(kind)) {
            return new int[]{Math.round(safeW * 0.81f), safeBottomY};
        }
        if ("menu".equals(kind)) {
            return new int[]{Math.round(safeW * 0.93f), safeTopY};
        }
        if ("url_bar".equals(kind)) {
            return new int[]{Math.round(safeW * 0.45f), safeTopY};
        }
        return new int[]{safeW / 2, safeBottomY};
    }

    private static int[] extractBounds(Object rawBounds) {
        if (!(rawBounds instanceof List)) {
            return null;
        }
        List<?> list = (List<?>) rawBounds;
        if (list.size() != 4) {
            return null;
        }
        int[] out = new int[4];
        for (int i = 0; i < 4; i++) {
            Object v = list.get(i);
            if (!(v instanceof Number)) {
                return null;
            }
            out[i] = ((Number) v).intValue();
        }
        return out;
    }

    private static String strLower(Object raw) {
        return raw == null ? "" : String.valueOf(raw).trim().toLowerCase(Locale.ROOT);
    }
}
