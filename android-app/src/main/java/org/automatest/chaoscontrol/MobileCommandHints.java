package org.automatest.chaoscontrol;

import java.util.Locale;

/**
 * Pure-JDK-17 zero-dependency mobile command hint helper shared by
 * ChaosEnvelopeVerifier and ShaftMcpMobileAdapter.
 */
public final class MobileCommandHints {
    private MobileCommandHints() {
    }

    public static String mobileCommandHint(String cmd) {
        if (cmd == null) {
            return "";
        }
        switch (cmd.trim().toLowerCase(Locale.ROOT)) {
            case "long_press":
                return "Use cmd='tap' with long_press_ms in [0, 5000]";
            case "replace_text":
                return "Use cmd='type' with replace_existing=true (or ui.replace_text)";
            case "select_all":
                return "Use cmd='key' with select_all=true (or keycode='A' with ctrl=true)";
            case "paste":
                return "Use cmd='ui.paste_text' with text (or cmd='key' with keycode='PASTE')";
            case "scroll_down":
                return "Use cmd='swipe' from lower y to upper y (or cmd='ui.scroll_until_visible')";
            case "scroll_up":
                return "Use cmd='swipe' from upper y to lower y (or cmd='ui.scroll_until_visible')";
            default:
                return "";
        }
    }

    public static String blockedPackageHint(String pkg) {
        String base = "Package blocked by owner_blocked_packages or package allowlist; update OwnerPolicy / exclude_packages in Chaos Control settings";
        if (pkg == null) {
            return base;
        }
        String trimmed = pkg.trim();
        return trimmed.isEmpty() ? base : base + " (" + trimmed + ")";
    }
}
