package org.automatest.chaoscontrol.ui.caliber;

/**
 * Pure-JDK-17 Caliber v2.1 Zero-Deformation, Zero-CLS Pre-Measurement, Optical Alignment
 * & K03 CTA Hierarchy contract (#401, Owner Decision P3).
 */
public final class CaliberLayoutContract {
    /** Press-down scale factor applied ONLY to leaf interactive buttons (never parent containers). */
    public static final float PRESS_DOWN_SCALE = 0.97f;
    public static final float REST_SCALE = 1.0f;
    /** Duration for ACTION_DOWN press-in animation (ms). */
    public static final int PRESS_DOWN_MS = 70;
    /** Duration for ACTION_UP / ACTION_CANCEL spring-back release animation (ms). */
    public static final int PRESS_RELEASE_MS = 110;
    /** Reduced-motion duration cut (ms). */
    public static final int REDUCED_MOTION_MS = 0;

    /** Optical alignment contract tolerances (automatest-brain#190 / #401). */
    public static final double MAX_OPTICAL_MIDLINE_DELTA_DP = 1.0d;
    public static final double MAX_OPTICAL_MIDLINE_DELTA_PX = 1.5d;

    /** K03 Hick's Law maximum primary (#E11D48) CTAs per screen surface. */
    public static final int MAX_PRIMARY_CTA_PER_SURFACE = 1;

    public enum Card3CtaRole {
        /** Primary accent CTA (#E11D48) — at most 1 per surface when no peer list competes. */
        PRIMARY_ACCENT,
        /** Secondary outline button (demoted Pair Device when peers exist). */
        SECONDARY_OUTLINE,
        /** Calm L2 (#1E293B / #64748B bordered) peer row action pill. */
        CALM_L2_PILL
    }

    private CaliberLayoutContract() {
    }

    public static int resolvePressDownMs(boolean reducedMotion) {
        return reducedMotion ? REDUCED_MOTION_MS : PRESS_DOWN_MS;
    }

    public static int resolvePressReleaseMs(boolean reducedMotion) {
        return reducedMotion ? REDUCED_MOTION_MS : PRESS_RELEASE_MS;
    }

    /**
     * Computes deterministic locked minimum width so stateful buttons (Touch/Trackpad, Ctrl/Ctrl*,
     * System/Light/Dark, Refresh/Syncing.../Updated, Retry/Retrying..., Mirror & Control/Opening...)
     * never trigger sibling layout reflow (CLS === 0.000) across any label state or fontScale.
     */
    public static int computeLockedMinWidthPx(float[] measuredLabelWidthsPx, int horizontalPaddingPx, int minFloorPx) {
        float maxLabel = 0f;
        if (measuredLabelWidthsPx != null) {
            for (float w : measuredLabelWidthsPx) {
                if (Float.isFinite(w) && w > maxLabel) {
                    maxLabel = w;
                }
            }
        }
        int pad = Math.max(0, horizontalPaddingPx);
        int floor = Math.max(0, minFloorPx);
        int computed = (int) Math.ceil(maxLabel) + pad;
        return Math.max(floor, computed);
    }

    /** Vertical or horizontal midline delta between two bounding intervals [aStart, aEnd] and [bStart, bEnd]. */
    public static double opticalMidlineDelta(double aStart, double aEnd, double bStart, double bEnd) {
        double midA = (aStart + aEnd) * 0.5d;
        double midB = (bStart + bEnd) * 0.5d;
        return Math.abs(midA - midB);
    }

    public static boolean isOpticallyAlignedDp(double aStartDp, double aEndDp, double bStartDp, double bEndDp) {
        return opticalMidlineDelta(aStartDp, aEndDp, bStartDp, bEndDp) <= MAX_OPTICAL_MIDLINE_DELTA_DP;
    }

    public static boolean isOpticallyAlignedPx(double aStartPx, double aEndPx, double bStartPx, double bEndPx) {
        return opticalMidlineDelta(aStartPx, aEndPx, bStartPx, bEndPx) <= MAX_OPTICAL_MIDLINE_DELTA_PX;
    }

    /**
     * Owner Decision P3 — Strict K03 Card 3 hierarchy:
     * - When peers exist, Pair Device demotes to SECONDARY_OUTLINE and every peer row action uses CALM_L2_PILL
     *   so at most 1 primary CTA (#E11D48) exists on the entire surface (never 3 stacked red slabs).
     * - When zero peers exist, Pair Device may hold PRIMARY_ACCENT only if no other primary CTA is active.
     */
    public static Card3CtaRole resolvePairDeviceCtaRole(boolean hasRemotePeers, boolean otherPrimaryCtaVisible) {
        if (hasRemotePeers || otherPrimaryCtaVisible) {
            return Card3CtaRole.SECONDARY_OUTLINE;
        }
        return Card3CtaRole.PRIMARY_ACCENT;
    }

    /** Peer row Mirror & Control buttons always use calm L2 pills per Owner Decision P3. */
    public static Card3CtaRole resolvePeerRowActionRole() {
        return Card3CtaRole.CALM_L2_PILL;
    }
}
