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
            default:
                return "";
        }
    }
}
