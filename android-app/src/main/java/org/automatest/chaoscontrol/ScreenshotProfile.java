package org.automatest.chaoscontrol;

import java.util.Locale;

/**
 * Pure-JDK-17 Android screenshot speed/quality profile helper (zero scrcpy dependency).
 * Zero android.* or org.json.* imports for direct JDK 17 compilation and unit testing.
 */
final class ScreenshotProfile {
    static final String PROFILE_FAST = "fast";
    static final String PROFILE_BALANCED = "balanced";
    static final String PROFILE_QUALITY = "quality";

    final String name;
    final int jpegQuality;
    final int maxLongEdgePx;

    private ScreenshotProfile(String name, int jpegQuality, int maxLongEdgePx) {
        this.name = name;
        this.jpegQuality = jpegQuality;
        this.maxLongEdgePx = maxLongEdgePx;
    }

    static ScreenshotProfile resolve(String rawProfile) {
        String key = (rawProfile == null || rawProfile.trim().isEmpty())
                ? PROFILE_BALANCED
                : rawProfile.trim().toLowerCase(Locale.ROOT);
        switch (key) {
            case PROFILE_FAST:
                return new ScreenshotProfile(PROFILE_FAST, 55, 720);
            case PROFILE_BALANCED:
                return new ScreenshotProfile(PROFILE_BALANCED, 80, 1280);
            case PROFILE_QUALITY:
                return new ScreenshotProfile(PROFILE_QUALITY, 90, 1920);
            default:
                throw new IllegalArgumentException("INVALID_SCREENSHOT_PROFILE: " + rawProfile);
        }
    }

    int[] computeScaledDimensions(int width, int height) {
        if (width <= 0 || height <= 0) {
            throw new IllegalArgumentException("INVALID_DIMENSIONS");
        }
        int longEdge = Math.max(width, height);
        if (longEdge <= maxLongEdgePx) {
            return new int[]{width, height};
        }
        double scale = ((double) maxLongEdgePx) / ((double) longEdge);
        int sw = Math.max(1, (int) Math.round(width * scale));
        int sh = Math.max(1, (int) Math.round(height * scale));
        return new int[]{sw, sh};
    }
}
