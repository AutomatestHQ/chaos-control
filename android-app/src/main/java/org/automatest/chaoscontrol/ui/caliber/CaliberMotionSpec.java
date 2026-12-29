package org.automatest.chaoscontrol.ui.caliber;

import java.util.Objects;

/**
 * Pure-JDK Caliber Design System v2.1 motion physics and UX law specifications ([11]..[20]),
 * wireframe hierarchy tokens ([K01]..[K05]), 375px/320px breakage guards ([R01]..[R05]),
 * and cold-start latency budgets ([P01]..[P04]).
 *
 * <p>Zero external runtime dependencies and zero Android framework imports so this contract
 * compiles identically under JDK 17 and Android API 35 d8 (--min-api 31).
 */
public final class CaliberMotionSpec {
    public static final String CALIBER_VERSION = "2.1";
    public static final String DATA_GEOMETRY = "caliber-v1";

    // [14] Rubber-band damping constant.
    public static final double RUBBER_BAND_CONSTANT = 0.55d;

    // Anti-pop floor: strictly > 0 so no entrance ever starts from a collapsed zero scale.
    public static final double MIN_ENTER_SCALE = 0.92d;

    // [18] Cross-platform Fitts hit-target floors (house default 48dp/48pt exceeds 44pt HIG floor).
    public static final int ANDROID_FITTS_MIN_DP = 48;
    public static final int IOS_FITTS_MIN_PT = 48;
    public static final int WEB_FITTS_MIN_PX = 40;
    public static final int DESKTOP_FITTS_MIN_PX = 36;
    public static final String DESTRUCTIVE_SPLIT_TOKEN = "margin-inline-end: auto";

    // [19] Hick's progressive disclosure cap.
    public static final int MAX_PRIMARY_CTA_PER_SURFACE = 1;

    // [20] Doherty flow budgets (<= 100ms sync ack, <= 380ms settle).
    public static final int DOHERTY_ACK_BUDGET_MS = 100;
    public static final int DOHERTY_SETTLE_BUDGET_MS = 380;

    // [P01]..[P04] Cold-start waterfall elimination budgets.
    public static final int COLD_START_SHELL_MS = 0;
    public static final int COLD_START_FANOUT_RTT_MS = 400;

    // [R01]..[R05] Compact mobile viewport floor (zero horizontal overflow).
    public static final int MIN_COMPACT_VIEWPORT_PX = 320;
    public static final int STANDARD_COMPACT_VIEWPORT_PX = 375;

    // [T01]..[T20] Practical typography and layout polish constants.
    public static final int BODY_FONT_WEIGHT = 400;
    public static final double DISPLAY_LINE_HEIGHT_RATIO = 1.15d;
    public static final String TEXT_ALIGN_PROSE = "start";
    public static final String FONT_FEATURE_TABULAR_ZERO = "tnum, zero";
    public static final String CSS_FONT_VARIANT_NUMERIC = "tabular-nums slashed-zero";
    public static final String MOBILE_VIEWPORT_HEIGHT_UNIT = "100svh";

    // Release safety: no runtime tuning surface shipped in production builds.
    public static final boolean PRODUCTION_TUNER_ENABLED = false;

    public enum LawId {
        CONFIRM_PULSE(11, "ConfirmPulse", "Gate-2 single-approval lease confirmation pulse"),
        SHARED_ELEMENT_MORPH(12, "SharedElementMorph", "Fleet device card to VirtualDisplay inspector morph"),
        OPTICAL_ICON_SWAP(13, "OpticalIconSwap", "mTLS/SPKI pairing copy and lock icon swap"),
        RUBBER_BAND_BOUNDARY(14, "RubberBandBoundary", "Bottom sheet rubber-band overscroll resistance"),
        MASKED_DIRECTIONAL_REVEAL(15, "MaskedDirectionalReveal", "Masked directional panel reveal"),
        STAGED_FOCUS_SCRIM(16, "StagedFocusScrim", "Two-Gate approval modal staged focus scrim"),
        FREQUENCY_ZERO_GATE(17, "FrequencyZeroGate", "0ms gate for audit receipt log scroll and reduced motion"),
        FITTS_HIT_TARGET_GUARD(18, "FittsHitTargetGuard", "48dp floor and destructive split opposite Approve"),
        HICKS_PROGRESSIVE_DISCLOSURE(19, "HicksProgressiveDisclosure", "Max 1 primary CTA per card or dialog"),
        DOHERTY_FLOW_BUDGET(20, "DohertyFlowBudget", "Optimistic ack <=100ms and settle <=380ms");

        public final int number;
        public final String symbol;
        public final String summary;

        LawId(int number, String symbol, String summary) {
            this.number = number;
            this.symbol = symbol;
            this.summary = summary;
        }
    }

    public enum MotionContext {
        APPROVAL_LEASE,
        FLEET_TO_INSPECTOR,
        ICON_TOGGLE,
        BOTTOM_SHEET,
        PANEL_REVEAL,
        APPROVAL_MODAL,
        AUDIT_RECEIPT_SCROLL,
        STANDARD_TRANSITION
    }

    public static final class MotionTiming {
        public final LawId law;
        public final int ackMs;
        public final int durationMs;
        public final double startScale;
        public final double endScale;
        public final double startAlpha;
        public final double endAlpha;
        public final boolean offMainThread;
        public final String reason;

        public MotionTiming(
                LawId law,
                int ackMs,
                int durationMs,
                double startScale,
                double endScale,
                double startAlpha,
                double endAlpha,
                boolean offMainThread,
                String reason) {
            this.law = Objects.requireNonNull(law, "law");
            this.ackMs = ackMs;
            this.durationMs = durationMs;
            this.startScale = startScale;
            this.endScale = endScale;
            this.startAlpha = startAlpha;
            this.endAlpha = endAlpha;
            this.offMainThread = offMainThread;
            this.reason = Objects.requireNonNull(reason, "reason");
        }

        public boolean isValid() {
            return ackMs >= 0
                    && ackMs <= DOHERTY_ACK_BUDGET_MS
                    && durationMs >= 0
                    && durationMs <= DOHERTY_SETTLE_BUDGET_MS
                    && Double.isFinite(startScale)
                    && Double.isFinite(endScale)
                    && startScale >= MIN_ENTER_SCALE
                    && endScale > 0.0d
                    && Double.isFinite(startAlpha)
                    && Double.isFinite(endAlpha)
                    && startAlpha >= 0.0d
                    && startAlpha <= 1.0d
                    && endAlpha >= 0.0d
                    && endAlpha <= 1.0d
                    && offMainThread;
        }
    }

    private CaliberMotionSpec() {
    }

    /** [11] ConfirmPulse for Gate-2 single-approval lease confirmation. */
    public static MotionTiming confirmPulse(boolean reducedMotion) {
        if (reducedMotion) {
            return zeroTiming(LawId.CONFIRM_PULSE, "reduced_motion");
        }
        return new MotionTiming(
                LawId.CONFIRM_PULSE,
                0,
                180,
                0.97d,
                1.0d,
                0.90d,
                1.0d,
                true,
                "gate2_lease_confirm");
    }

    /** [12] SharedElementMorph from fleet device card to live VirtualDisplay inspector. */
    public static MotionTiming sharedElementMorph(boolean reducedMotion) {
        if (reducedMotion) {
            return zeroTiming(LawId.SHARED_ELEMENT_MORPH, "reduced_motion");
        }
        return new MotionTiming(
                LawId.SHARED_ELEMENT_MORPH,
                0,
                280,
                0.94d,
                1.0d,
                0.92d,
                1.0d,
                true,
                "fleet_card_to_virtual_display");
    }

    /** [13] OpticalIconSwap for mTLS/SPKI pairing copy and lock toggles. */
    public static MotionTiming opticalIconSwap(boolean reducedMotion) {
        if (reducedMotion) {
            return zeroTiming(LawId.OPTICAL_ICON_SWAP, "reduced_motion");
        }
        return new MotionTiming(
                LawId.OPTICAL_ICON_SWAP,
                0,
                140,
                MIN_ENTER_SCALE,
                1.0d,
                0.85d,
                1.0d,
                true,
                "mtls_spki_icon_swap");
    }

    /**
     * [14] RubberBandBoundary resistance curve:
     * d' = (0.55 * |d| * R) / (|d| + 0.55 * R), overflow-safe and sign-preserving.
     */
    public static double rubberBandBoundary(double displacement, double dimension) {
        if (!Double.isFinite(displacement) || !Double.isFinite(dimension) || dimension <= 0.0d || displacement == 0.0d) {
            return 0.0d;
        }
        double absD = Math.abs(displacement);
        double scaledR = RUBBER_BAND_CONSTANT * dimension;
        double resisted = (absD >= scaledR)
                ? (scaledR / (1.0d + scaledR / absD))
                : (absD / (1.0d + absD / scaledR));
        if (!Double.isFinite(resisted)) {
            return 0.0d;
        }
        return Math.copySign(resisted, displacement);
    }

    /** [14] Bottom sheet settle timing. */
    public static MotionTiming rubberBandTiming(boolean reducedMotion) {
        if (reducedMotion) {
            return zeroTiming(LawId.RUBBER_BAND_BOUNDARY, "reduced_motion");
        }
        return new MotionTiming(
                LawId.RUBBER_BAND_BOUNDARY,
                0,
                240,
                1.0d,
                1.0d,
                1.0d,
                1.0d,
                true,
                "bottom_sheet_rubber_band");
    }

    /** [15] MaskedDirectionalReveal with non-zero optical start scale. */
    public static MotionTiming maskedDirectionalReveal(boolean reducedMotion) {
        if (reducedMotion) {
            return zeroTiming(LawId.MASKED_DIRECTIONAL_REVEAL, "reduced_motion");
        }
        return new MotionTiming(
                LawId.MASKED_DIRECTIONAL_REVEAL,
                0,
                220,
                0.96d,
                1.0d,
                0.0d,
                1.0d,
                true,
                "masked_directional_reveal");
    }

    /** [16] StagedFocusScrim for the Two-Gate approval modal. */
    public static MotionTiming stagedFocusScrim(boolean reducedMotion) {
        if (reducedMotion) {
            return zeroTiming(LawId.STAGED_FOCUS_SCRIM, "reduced_motion");
        }
        return new MotionTiming(
                LawId.STAGED_FOCUS_SCRIM,
                0,
                200,
                1.0d,
                1.0d,
                0.0d,
                1.0d,
                true,
                "two_gate_approval_scrim");
    }

    public static double scrimTargetAlpha(boolean dark) {
        return dark ? 0.60d : 0.40d;
    }

    /** [17] FrequencyZeroGate: collapses to 0ms on audit receipt scrolling and reduced motion. */
    public static int frequencyZeroGate(MotionContext context, boolean reducedMotion) {
        if (reducedMotion || context == MotionContext.AUDIT_RECEIPT_SCROLL) {
            return 0;
        }
        return resolveTiming(context, false).durationMs;
    }

    /** Resolve the canonical timing spec for a given motion law with reduced/high-frequency collapse. */
    public static MotionTiming resolveTiming(LawId law, boolean reducedMotion, boolean highFrequency) {
        Objects.requireNonNull(law, "law");
        if (reducedMotion || highFrequency || law == LawId.FREQUENCY_ZERO_GATE) {
            return zeroTiming(
                    law,
                    law == LawId.FREQUENCY_ZERO_GATE || highFrequency
                            ? "high_frequency_gate"
                            : "reduced_motion");
        }
        switch (law) {
            case CONFIRM_PULSE:
                return confirmPulse(false);
            case SHARED_ELEMENT_MORPH:
                return sharedElementMorph(false);
            case OPTICAL_ICON_SWAP:
                return opticalIconSwap(false);
            case RUBBER_BAND_BOUNDARY:
                return rubberBandTiming(false);
            case MASKED_DIRECTIONAL_REVEAL:
                return maskedDirectionalReveal(false);
            case STAGED_FOCUS_SCRIM:
                return stagedFocusScrim(false);
            case FITTS_HIT_TARGET_GUARD:
            case HICKS_PROGRESSIVE_DISCLOSURE:
            case DOHERTY_FLOW_BUDGET:
            default:
                return new MotionTiming(
                        law,
                        0,
                        180,
                        0.98d,
                        1.0d,
                        0.95d,
                        1.0d,
                        true,
                        "ux_law_transition");
        }
    }

    /** Resolve the canonical timing spec for a given interaction context. */
    public static MotionTiming resolveTiming(MotionContext context, boolean reducedMotion) {
        Objects.requireNonNull(context, "context");
        if (context == MotionContext.AUDIT_RECEIPT_SCROLL) {
            return zeroTiming(LawId.FREQUENCY_ZERO_GATE, "high_frequency_audit_scroll");
        }
        if (reducedMotion) {
            return zeroTiming(LawId.FREQUENCY_ZERO_GATE, "reduced_motion");
        }
        switch (context) {
            case APPROVAL_LEASE:
                return confirmPulse(false);
            case FLEET_TO_INSPECTOR:
                return sharedElementMorph(false);
            case ICON_TOGGLE:
                return opticalIconSwap(false);
            case BOTTOM_SHEET:
                return rubberBandTiming(false);
            case PANEL_REVEAL:
                return maskedDirectionalReveal(false);
            case APPROVAL_MODAL:
                return stagedFocusScrim(false);
            case STANDARD_TRANSITION:
            default:
                return new MotionTiming(
                        LawId.DOHERTY_FLOW_BUDGET,
                        0,
                        180,
                        0.98d,
                        1.0d,
                        0.95d,
                        1.0d,
                        true,
                        "standard_transition");
        }
    }

    /** [18] FittsHitTargetGuard: Android touch targets must be at least 48dp. */
    public static boolean validateFittsTargetDp(int sizeDp) {
        return sizeDp >= ANDROID_FITTS_MIN_DP;
    }

    public static int clampFittsTargetDp(int sizeDp) {
        return Math.max(ANDROID_FITTS_MIN_DP, sizeDp);
    }

    /** [18] Destructive Unpair/Revoke must split opposite Approve when both appear together. */
    public static boolean isDestructiveSeparatedOppositeApprove(
            boolean hasDestructive, boolean hasApprove, boolean splitOppositeEdge) {
        if (!hasDestructive || !hasApprove) {
            return true;
        }
        return splitOppositeEdge;
    }

    /** [19] HicksProgressiveDisclosure: at most 1 primary CTA per card or dialog. */
    public static boolean validatePrimaryCtaCount(int primaryCtaCount) {
        return primaryCtaCount >= 0 && primaryCtaCount <= MAX_PRIMARY_CTA_PER_SURFACE;
    }

    /** [20] DohertyFlowBudget: optimistic envelope seal ack <=100ms, settle <=380ms. */
    public static boolean validateDohertyBudget(int ackMs, int settleMs) {
        return ackMs >= 0
                && ackMs <= DOHERTY_ACK_BUDGET_MS
                && settleMs >= 0
                && settleMs <= DOHERTY_SETTLE_BUDGET_MS;
    }

    /** [K01]..[K05] Optical concentric radius law: R_outer = R_inner + padding. */
    public static int concentricOuterRadiusDp(int innerRadiusDp, int paddingDp) {
        if (innerRadiusDp < 0 || paddingDp < 0) {
            throw new IllegalArgumentException("Radius and padding must be non-negative");
        }
        return innerRadiusDp + paddingDp;
    }

    /** [R01]..[R05] Zero horizontal overflow at 320px/375px and above. */
    public static boolean allowsHorizontalOverflow(int viewportWidthPx) {
        return viewportWidthPx < MIN_COMPACT_VIEWPORT_PX;
    }

    /** [P01]..[P04] 0ms cached entitlement shell and <=400ms parallel launch fan-out. */
    public static boolean validateColdStartBudget(int cachedShellMs, int parallelFanoutMs) {
        return cachedShellMs == COLD_START_SHELL_MS
                && parallelFanoutMs >= 0
                && parallelFanoutMs <= COLD_START_FANOUT_RTT_MS;
    }

    private static MotionTiming zeroTiming(LawId law, String reason) {
        return new MotionTiming(law, 0, 0, 1.0d, 1.0d, 1.0d, 1.0d, true, reason);
    }
}
