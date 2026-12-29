package org.automatest.chaoscontrol;

import java.util.Locale;

final class ThemePalette {
    static final String MODE_SYSTEM = "system";
    static final String MODE_LIGHT = "light";
    static final String MODE_DARK = "dark";

    final boolean dark;
    final int bgPage;
    final int bgCard;
    final int bgInput;
    final int bgConsole;
    final int border;
    final int textPrimary;
    final int textSecondary;
    final int accentPrimary;
    final int accentOnPrimary;
    final int pillOkBg;
    final int pillOkFg;
    final int pillWarnBg;
    final int pillWarnFg;
    final int pillErrBg;
    final int pillErrFg;
    // Caliber v2.0 Phase-2 semantic chrome & Display-0 Guide HUD tokens
    final int consoleFg;
    final int btnSecondaryBg;
    final int btnSecondaryStroke;
    final int btnSecondaryFg;
    final int hudPillBg;
    final int hudPillFg;
    final int hudLabelStroke;
    final int switchThumbChecked;
    final int switchThumbUnchecked;
    final int switchTrackChecked;
    final int switchTrackUnchecked;

    private ThemePalette(
            boolean dark, int bgPage, int bgCard, int bgInput, int bgConsole, int border,
            int textPrimary, int textSecondary, int accentPrimary, int accentOnPrimary,
            int pillOkBg, int pillOkFg, int pillWarnBg, int pillWarnFg, int pillErrBg, int pillErrFg,
            int consoleFg, int btnSecondaryBg, int btnSecondaryStroke, int btnSecondaryFg,
            int hudPillBg, int hudPillFg, int hudLabelStroke,
            int switchThumbChecked, int switchThumbUnchecked,
            int switchTrackChecked, int switchTrackUnchecked) {
        this.dark = dark;
        this.bgPage = bgPage;
        this.bgCard = bgCard;
        this.bgInput = bgInput;
        this.bgConsole = bgConsole;
        this.border = border;
        this.textPrimary = textPrimary;
        this.textSecondary = textSecondary;
        this.accentPrimary = accentPrimary;
        this.accentOnPrimary = accentOnPrimary;
        this.pillOkBg = pillOkBg;
        this.pillOkFg = pillOkFg;
        this.pillWarnBg = pillWarnBg;
        this.pillWarnFg = pillWarnFg;
        this.pillErrBg = pillErrBg;
        this.pillErrFg = pillErrFg;
        this.consoleFg = consoleFg;
        this.btnSecondaryBg = btnSecondaryBg;
        this.btnSecondaryStroke = btnSecondaryStroke;
        this.btnSecondaryFg = btnSecondaryFg;
        this.hudPillBg = hudPillBg;
        this.hudPillFg = hudPillFg;
        this.hudLabelStroke = hudLabelStroke;
        this.switchThumbChecked = switchThumbChecked;
        this.switchThumbUnchecked = switchThumbUnchecked;
        this.switchTrackChecked = switchTrackChecked;
        this.switchTrackUnchecked = switchTrackUnchecked;
    }

    static String normalizeMode(String mode) {
        if (mode == null) {
            return MODE_SYSTEM;
        }
        String clean = mode.trim().toLowerCase(Locale.ROOT);
        if (MODE_LIGHT.equals(clean)) {
            return MODE_LIGHT;
        }
        if (MODE_DARK.equals(clean)) {
            return MODE_DARK;
        }
        return MODE_SYSTEM;
    }

    static String nextMode(String current) {
        String m = normalizeMode(current);
        if (MODE_SYSTEM.equals(m)) {
            return MODE_LIGHT;
        }
        if (MODE_LIGHT.equals(m)) {
            return MODE_DARK;
        }
        return MODE_SYSTEM;
    }

    static String modeDisplayName(String mode) {
        String m = normalizeMode(mode);
        if (MODE_LIGHT.equals(m)) {
            return "Light";
        }
        if (MODE_DARK.equals(m)) {
            return "Dark";
        }
        return "System Default";
    }

    static String modeLabel(String mode) {
        String m = normalizeMode(mode);
        if (MODE_LIGHT.equals(m)) {
            return "Theme: Light";
        }
        if (MODE_DARK.equals(m)) {
            return "Theme: Dark";
        }
        return "Theme: System";
    }

    static String modeAccessibilityDescription(String mode) {
        return "Theme mode. Tap to switch to " + modeDisplayName(nextMode(mode)) + ".";
    }

    static ThemePalette resolve(String mode, boolean systemDark) {
        String m = normalizeMode(mode);
        if (MODE_LIGHT.equals(m)) {
            return light();
        }
        if (MODE_DARK.equals(m)) {
            return dark();
        }
        return systemDark ? dark() : light();
    }

    static ThemePalette dark() {
        return new ThemePalette(
                true,
                0xFF0F172A, 0xFF162033, 0xFF0F172A, 0xFF0F172A, 0xFF64748B,
                0xFFFFFFFF, 0xFF94A3B8, 0xFFE11D48, 0xFFFFFFFF,
                0xFF162033, 0xFF6EE7B7, 0xFF162033, 0xFFFCD34D, 0xFF162033, 0xFFFDA4AF,
                0xFFF2F5F8, 0xFF1E293B, 0xFF64748B, 0xFFFFFFFF,
                0xEE0F172A, 0xFFFFFFFF, 0xFF64748B,
                0xFFFFFFFF, 0xFFFFFFFF, 0xFF059669, 0xFF64748B);
    }

    static ThemePalette light() {
        return new ThemePalette(
                false,
                0xFFFFFFFF, 0xFFF8FAFC, 0xFFF8FAFC, 0xFFFFFFFF, 0xFF526378,
                0xFF0F172A, 0xFF475569, 0xFFC4162A, 0xFFFFFFFF,
                0xFFD1FAE5, 0xFF065F46, 0xFFFEF3C7, 0xFF92400E, 0xFFFFE4E6, 0xFF9F1239,
                0xFF0F172A, 0xFFFFFFFF, 0xFF526378, 0xFF00335C,
                0xF2FFFFFF, 0xFF0F172A, 0xFF526378,
                0xFFFFFFFF, 0xFFFFFFFF, 0xFF047857, 0xFF64748B);
    }

    // Caliber Design System v2.1 lightweight pure-JDK helpers (zero android.* imports).
    static final String CALIBER_SPEC_VERSION = "2.1";
    static final String DATA_GEOMETRY = "caliber-v1";
    static final int ANDROID_FITTS_MIN_DP = 48;

    int elevatedSurface() {
        return elevatedSurface(dark);
    }

    static int elevatedSurface(boolean dark) {
        return dark ? 0xFF1E293B : 0xFFF1F5F9;
    }

    static int primaryCta(boolean dark) {
        return dark ? 0xFFE11D48 : 0xFFC4162A;
    }

    static int borderNeutral(boolean dark) {
        return dark ? 0xFF64748B : 0xFF526378;
    }

    static boolean shouldCollapseMotion(boolean highFrequency, boolean reducedMotion) {
        return highFrequency || reducedMotion;
    }
}
