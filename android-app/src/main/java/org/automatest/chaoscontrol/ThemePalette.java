package org.automatest.chaoscontrol;

final class ThemePalette {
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

    private ThemePalette(
            boolean dark, int bgPage, int bgCard, int bgInput, int bgConsole, int border,
            int textPrimary, int textSecondary, int accentPrimary, int accentOnPrimary,
            int pillOkBg, int pillOkFg, int pillWarnBg, int pillWarnFg, int pillErrBg, int pillErrFg) {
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
    }

    static ThemePalette dark() {
        return new ThemePalette(
                true,
                0xFF0B1220, 0xFF131D31, 0xFF0D1627, 0xFF070C16, 0xFF243452,
                0xFFF1F5F9, 0xFF94A3B8, 0xFF0A6FBF, 0xFFFFFFFF,
                0xFF064E3B, 0xFF6EE7B7, 0xFF451A03, 0xFFFCD34D, 0xFF4C0519, 0xFFFDA4AF);
    }

    static ThemePalette light() {
        return new ThemePalette(
                false,
                0xFFF1F5F9, 0xFFFFFFFF, 0xFFF8FAFC, 0xFF0F172A, 0xFFCBD5E1,
                0xFF0F172A, 0xFF475569, 0xFF0060A8, 0xFFFFFFFF,
                0xFFD1FAE5, 0xFF065F46, 0xFFFEF3C7, 0xFF92400E, 0xFFFFE4E6, 0xFF9F1239);
    }
}
