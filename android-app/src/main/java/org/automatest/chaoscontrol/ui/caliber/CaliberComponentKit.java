package org.automatest.chaoscontrol.ui.caliber;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Pure-JDK Caliber Design System v2.1 12-component x 8-state kit for Chaos Control Android.
 *
 * <p>Uses L0/L1/L2 tonal elevation (#FFFFFF/#F8FAFC/#F1F5F9 light, #0F172A/#162033/#1E293B dark),
 * #64748B dark border (3.75:1 on #0F172A), #C4162A light / #E11D48 dark primary CTA,
 * optical concentric radii, tabular-nums slashed-zero metrics, and 48dp Fitts hit targets.
 * Zero external runtime dependencies and zero Android framework imports.
 */
public final class CaliberComponentKit {
    public static final String CALIBER_VERSION = CaliberMotionSpec.CALIBER_VERSION;
    public static final String DATA_GEOMETRY = CaliberMotionSpec.DATA_GEOMETRY;
    public static final int COMPONENT_COUNT = 12;
    public static final int STATE_COUNT = 8;
    public static final boolean PRODUCTION_TUNER_ENABLED = false;

    public static final class Tokens {
        public final boolean dark;
        public final int bgL0Page;
        public final int bgL1Card;
        public final int bgL2Elevated;
        public final int border;
        public final int hairline;
        public final int textPrimary;
        public final int textSecondary;
        public final int primaryCta;
        public final int onPrimaryCta;
        public final int focusRing;
        public final int pillOkBg;
        public final int pillOkFg;
        public final int pillWarnBg;
        public final int pillWarnFg;
        public final int pillErrBg;
        public final int pillErrFg;
        public final double scrimAlpha;

        private Tokens(
                boolean dark,
                int bgL0Page,
                int bgL1Card,
                int bgL2Elevated,
                int border,
                int hairline,
                int textPrimary,
                int textSecondary,
                int primaryCta,
                int onPrimaryCta,
                int focusRing,
                int pillOkBg,
                int pillOkFg,
                int pillWarnBg,
                int pillWarnFg,
                int pillErrBg,
                int pillErrFg,
                double scrimAlpha) {
            this.dark = dark;
            this.bgL0Page = bgL0Page;
            this.bgL1Card = bgL1Card;
            this.bgL2Elevated = bgL2Elevated;
            this.border = border;
            this.hairline = hairline;
            this.textPrimary = textPrimary;
            this.textSecondary = textSecondary;
            this.primaryCta = primaryCta;
            this.onPrimaryCta = onPrimaryCta;
            this.focusRing = focusRing;
            this.pillOkBg = pillOkBg;
            this.pillOkFg = pillOkFg;
            this.pillWarnBg = pillWarnBg;
            this.pillWarnFg = pillWarnFg;
            this.pillErrBg = pillErrBg;
            this.pillErrFg = pillErrFg;
            this.scrimAlpha = scrimAlpha;
        }
    }

    private static final Tokens LIGHT_TOKENS = new Tokens(
            false,
            0xFFFFFFFF,
            0xFFF8FAFC,
            0xFFF1F5F9,
            0xFF526378,
            0xFFCBD5E1,
            0xFF0F172A,
            0xFF475569,
            0xFFC4162A,
            0xFFFFFFFF,
            0xFF00335C,
            0xFFD1FAE5,
            0xFF065F46,
            0xFFFEF3C7,
            0xFF92400E,
            0xFFFFE4E6,
            0xFF9F1239,
            0.40d);

    private static final Tokens DARK_TOKENS = new Tokens(
            true,
            0xFF0F172A,
            0xFF162033,
            0xFF1E293B,
            0xFF64748B,
            0xFF293548,
            0xFFFFFFFF,
            0xFF94A3B8,
            0xFFE11D48,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0xFF162033,
            0xFF6EE7B7,
            0xFF162033,
            0xFFFCD34D,
            0xFF162033,
            0xFFFDA4AF,
            0.60d);

    public enum ComponentId {
        CALIBER_SQUIRCLE_BADGE("CaliberSquircleBadge", CaliberMotionSpec.LawId.OPTICAL_ICON_SWAP, true, false, "image", 6, 6),
        CALIBER_ACTION_BUTTON("CaliberActionButton", CaliberMotionSpec.LawId.CONFIRM_PULSE, false, true, "button", 8, 12),
        CALIBER_CALM_PILL("CaliberCalmPill", CaliberMotionSpec.LawId.FREQUENCY_ZERO_GATE, false, false, "status", 6, 8),
        CALIBER_CARD_SURFACE("CaliberCardSurface", CaliberMotionSpec.LawId.SHARED_ELEMENT_MORPH, false, false, "region", 10, 14),
        CALIBER_SHARED_MODAL_SHEET("CaliberSharedModalSheet", CaliberMotionSpec.LawId.STAGED_FOCUS_SCRIM, false, true, "dialog", 12, 16),
        CALIBER_SEGMENTED_SWITCH("CaliberSegmentedSwitch", CaliberMotionSpec.LawId.OPTICAL_ICON_SWAP, false, false, "switch", 8, 4),
        CALIBER_STATUS_INDICATOR("CaliberStatusIndicator", CaliberMotionSpec.LawId.FREQUENCY_ZERO_GATE, true, false, "status", 4, 6),
        CALIBER_DISCLOSURE_PANEL("CaliberDisclosurePanel", CaliberMotionSpec.LawId.MASKED_DIRECTIONAL_REVEAL, false, false, "region", 8, 12),
        CALIBER_TOAST_BANNER("CaliberToastBanner", CaliberMotionSpec.LawId.DOHERTY_FLOW_BUDGET, false, false, "alert", 8, 12),
        CALIBER_SEARCH_COMMAND_BAR("CaliberSearchCommandBar", CaliberMotionSpec.LawId.FREQUENCY_ZERO_GATE, true, false, "searchbox", 8, 10),
        CALIBER_METRIC_TILE("CaliberMetricTile", CaliberMotionSpec.LawId.FREQUENCY_ZERO_GATE, true, false, "figure", 8, 12),
        CALIBER_EMPTY_ERROR_STATE("CaliberEmptyErrorState", CaliberMotionSpec.LawId.HICKS_PROGRESSIVE_DISCLOSURE, false, false, "status", 10, 16);

        public final String symbol;
        public final CaliberMotionSpec.LawId primaryMotionLaw;
        public final boolean usesTabularNums;
        public final boolean destructiveSplitOpposite;
        public final String accessibilityRole;
        public final int innerRadiusDp;
        public final int paddingDp;

        ComponentId(
                String symbol,
                CaliberMotionSpec.LawId primaryMotionLaw,
                boolean usesTabularNums,
                boolean destructiveSplitOpposite,
                String accessibilityRole,
                int innerRadiusDp,
                int paddingDp) {
            this.symbol = symbol;
            this.primaryMotionLaw = primaryMotionLaw;
            this.usesTabularNums = usesTabularNums;
            this.destructiveSplitOpposite = destructiveSplitOpposite;
            this.accessibilityRole = accessibilityRole;
            this.innerRadiusDp = innerRadiusDp;
            this.paddingDp = paddingDp;
        }
    }

    public enum ComponentState {
        DEFAULT("default"),
        HOVER("hover"),
        FOCUS_VISIBLE("focus_visible"),
        ACTIVE("active"),
        DISABLED("disabled"),
        LOADING("loading"),
        EMPTY("empty"),
        ERROR("error");

        public final String key;

        ComponentState(String key) {
            this.key = key;
        }
    }

    public static final class ComponentSpec {
        public final ComponentId id;
        public final ComponentState state;
        public final int bgArgb;
        public final int fgArgb;
        public final int borderArgb;
        public final int borderWidthDp;
        public final int focusRingArgb;
        public final int focusRingWidthDp;
        public final int minTouchTargetDp;
        public final int innerRadiusDp;
        public final int paddingDp;
        public final int outerRadiusDp;
        public final double opacity;
        public final double scale;
        public final String fontFeatureSettings;
        public final int maxPrimaryCtas;
        public final CaliberMotionSpec.LawId primaryMotionLaw;
        public final boolean usesTabularNums;
        public final boolean destructiveSplitOpposite;
        public final boolean supportsRtlStartAlign;
        public final String accessibilityRole;
        public final boolean sentenceCaseControl;
        public final boolean productionTunerEnabled;

        ComponentSpec(
                ComponentId id,
                ComponentState state,
                int bgArgb,
                int fgArgb,
                int borderArgb,
                int borderWidthDp,
                int focusRingArgb,
                int focusRingWidthDp,
                int minTouchTargetDp,
                int innerRadiusDp,
                int paddingDp,
                int outerRadiusDp,
                double opacity,
                double scale,
                String fontFeatureSettings,
                int maxPrimaryCtas,
                CaliberMotionSpec.LawId primaryMotionLaw,
                boolean usesTabularNums,
                boolean destructiveSplitOpposite,
                boolean supportsRtlStartAlign,
                String accessibilityRole,
                boolean sentenceCaseControl,
                boolean productionTunerEnabled) {
            this.id = Objects.requireNonNull(id, "id");
            this.state = Objects.requireNonNull(state, "state");
            this.bgArgb = bgArgb;
            this.fgArgb = fgArgb;
            this.borderArgb = borderArgb;
            this.borderWidthDp = borderWidthDp;
            this.focusRingArgb = focusRingArgb;
            this.focusRingWidthDp = focusRingWidthDp;
            this.minTouchTargetDp = minTouchTargetDp;
            this.innerRadiusDp = innerRadiusDp;
            this.paddingDp = paddingDp;
            this.outerRadiusDp = outerRadiusDp;
            this.opacity = opacity;
            this.scale = scale;
            this.fontFeatureSettings = Objects.requireNonNull(fontFeatureSettings, "fontFeatureSettings");
            this.maxPrimaryCtas = maxPrimaryCtas;
            this.primaryMotionLaw = Objects.requireNonNull(primaryMotionLaw, "primaryMotionLaw");
            this.usesTabularNums = usesTabularNums;
            this.destructiveSplitOpposite = destructiveSplitOpposite;
            this.supportsRtlStartAlign = supportsRtlStartAlign;
            this.accessibilityRole = Objects.requireNonNull(accessibilityRole, "accessibilityRole");
            this.sentenceCaseControl = sentenceCaseControl;
            this.productionTunerEnabled = productionTunerEnabled;
        }
    }

    private CaliberComponentKit() {
    }

    public static Tokens tokens(boolean dark) {
        return dark ? DARK_TOKENS : LIGHT_TOKENS;
    }

    public static ComponentSpec spec(ComponentId id, ComponentState state, boolean dark) {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(state, "state");
        Tokens t = tokens(dark);

        int bg;
        int fg;
        int border = t.border;
        int borderWidth = 1;
        int focusRingWidth = (state == ComponentState.FOCUS_VISIBLE) ? 2 : 0;
        double opacity = 1.0d;
        double scale = 1.0d;

        switch (id) {
            case CALIBER_ACTION_BUTTON:
                bg = t.primaryCta;
                fg = t.onPrimaryCta;
                border = t.dark ? t.border : t.primaryCta;
                break;
            case CALIBER_CALM_PILL:
            case CALIBER_STATUS_INDICATOR:
                bg = t.pillOkBg;
                fg = t.pillOkFg;
                border = t.border;
                break;
            case CALIBER_CARD_SURFACE:
            case CALIBER_DISCLOSURE_PANEL:
            case CALIBER_METRIC_TILE:
                bg = t.bgL1Card;
                fg = t.textPrimary;
                border = t.border;
                break;
            case CALIBER_SHARED_MODAL_SHEET:
            case CALIBER_TOAST_BANNER:
            case CALIBER_SEARCH_COMMAND_BAR:
            case CALIBER_SEGMENTED_SWITCH:
            case CALIBER_SQUIRCLE_BADGE:
                bg = t.bgL2Elevated;
                fg = t.textPrimary;
                border = t.border;
                break;
            case CALIBER_EMPTY_ERROR_STATE:
            default:
                bg = t.bgL1Card;
                fg = t.textSecondary;
                border = t.border;
                break;
        }

        switch (state) {
            case HOVER:
                if (id != ComponentId.CALIBER_ACTION_BUTTON) {
                    bg = t.bgL2Elevated;
                }
                borderWidth = 1;
                break;
            case FOCUS_VISIBLE:
                focusRingWidth = 2;
                border = t.focusRing;
                borderWidth = 2;
                break;
            case ACTIVE:
                if (id != ComponentId.CALIBER_ACTION_BUTTON) {
                    bg = t.bgL2Elevated;
                }
                scale = 0.98d;
                break;
            case DISABLED:
                opacity = 0.52d;
                break;
            case LOADING:
                opacity = 0.78d;
                break;
            case EMPTY:
                bg = t.bgL1Card;
                fg = t.textSecondary;
                break;
            case ERROR:
                bg = t.pillErrBg;
                fg = t.pillErrFg;
                border = t.primaryCta;
                borderWidth = 1;
                break;
            case DEFAULT:
            default:
                break;
        }

        int outerRadius = CaliberMotionSpec.concentricOuterRadiusDp(id.innerRadiusDp, id.paddingDp);
        String fontFeatures = id.usesTabularNums ? CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO : "";

        return new ComponentSpec(
                id,
                state,
                bg,
                fg,
                border,
                borderWidth,
                t.focusRing,
                focusRingWidth,
                CaliberMotionSpec.ANDROID_FITTS_MIN_DP,
                id.innerRadiusDp,
                id.paddingDp,
                outerRadius,
                opacity,
                scale,
                fontFeatures,
                CaliberMotionSpec.MAX_PRIMARY_CTA_PER_SURFACE,
                id.primaryMotionLaw,
                id.usesTabularNums,
                id.destructiveSplitOpposite,
                true,
                id.accessibilityRole,
                true,
                PRODUCTION_TUNER_ENABLED);
    }

    public static List<ComponentSpec> allSpecs(boolean dark) {
        List<ComponentSpec> out = new ArrayList<>(COMPONENT_COUNT * STATE_COUNT);
        for (ComponentId id : ComponentId.values()) {
            for (ComponentState state : ComponentState.values()) {
                out.add(spec(id, state, dark));
            }
        }
        return Collections.unmodifiableList(out);
    }

    public static boolean validateSurface(
            int primaryCtaCount,
            boolean hasDestructive,
            boolean hasApprove,
            boolean destructiveSplitOpposite,
            int minHitTargetDp,
            int ackMs,
            int settleMs) {
        return CaliberMotionSpec.validatePrimaryCtaCount(primaryCtaCount)
                && CaliberMotionSpec.isDestructiveSeparatedOppositeApprove(
                        hasDestructive, hasApprove, destructiveSplitOpposite)
                && CaliberMotionSpec.validateFittsTargetDp(minHitTargetDp)
                && CaliberMotionSpec.validateDohertyBudget(ackMs, settleMs);
    }

    public static boolean validateStateCoverage(boolean dark) {
        List<ComponentSpec> specs = allSpecs(dark);
        if (specs.size() != COMPONENT_COUNT * STATE_COUNT) {
            return false;
        }
        for (ComponentSpec s : specs) {
            if (s.scale <= 0.0d
                    || s.outerRadiusDp != s.innerRadiusDp + s.paddingDp
                    || s.minTouchTargetDp < CaliberMotionSpec.ANDROID_FITTS_MIN_DP
                    || s.maxPrimaryCtas > CaliberMotionSpec.MAX_PRIMARY_CTA_PER_SURFACE
                    || !s.supportsRtlStartAlign
                    || s.productionTunerEnabled) {
                return false;
            }
            if (s.state == ComponentState.FOCUS_VISIBLE && s.focusRingWidthDp < 2) {
                return false;
            }
            if (s.usesTabularNums
                    && !CaliberMotionSpec.FONT_FEATURE_TABULAR_ZERO.equals(s.fontFeatureSettings)) {
                return false;
            }
        }
        return true;
    }
}
