package org.automatest.chaoscontrol;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Pure-JDK-17 swipe and strict numeric validation helper shared by
 * ChaosEnvelopeVerifier and ShaftMcpMobileAdapter (zero Android or org.json dependencies).
 */
final class SwipeValidator {
    static final double MIN_SCROLL_SWIPE_DIST_PX = 120.0;
    static final long MIN_SCROLL_SWIPE_DURATION_MS = 180L;
    private static final Pattern STRICT_DECIMAL_DOUBLE_RE =
            Pattern.compile("[+-]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[eE][+-]?[0-9]+)?");
    private static final Pattern STRICT_ASCII_INT_RE = Pattern.compile("-?[0-9]+");

    private SwipeValidator() {
    }

    static String validateReadOnlySwipe(Map<String, Object> step, String contextLabel) {
        final double dx;
        final double dy;
        if (step.containsKey("x1") && step.containsKey("y1") && step.containsKey("x2") && step.containsKey("y2")) {
            Double x1 = parseFiniteDoubleOrNull(step.get("x1"));
            Double y1 = parseFiniteDoubleOrNull(step.get("y1"));
            Double x2 = parseFiniteDoubleOrNull(step.get("x2"));
            Double y2 = parseFiniteDoubleOrNull(step.get("y2"));
            if (x1 == null || y1 == null || x2 == null || y2 == null) {
                return "invalid swipe coordinates in " + contextLabel;
            }
            dx = x2 - x1;
            dy = y2 - y1;
        } else if (step.containsKey("dx") || step.containsKey("dy")) {
            Double dxObj = step.containsKey("dx") ? parseFiniteDoubleOrNull(step.get("dx")) : Double.valueOf(0.0);
            Double dyObj = step.containsKey("dy") ? parseFiniteDoubleOrNull(step.get("dy")) : Double.valueOf(0.0);
            if (dxObj == null || dyObj == null) {
                return "invalid swipe coordinates in " + contextLabel;
            }
            dx = dxObj;
            dy = dyObj;
        } else {
            dx = 0.0;
            dy = 0.0;
        }
        if (!Double.isFinite(dx) || !Double.isFinite(dy)) {
            return "non-finite swipe delta in " + contextLabel;
        }
        Long durMs = step.containsKey("duration_ms")
                ? parseStrictIntegralLongOrNull(step.get("duration_ms"), false)
                : Long.valueOf(0L);
        if (durMs == null) {
            return "invalid swipe duration_ms in " + contextLabel;
        }
        double dist = Math.hypot(dx, dy);
        if (!Double.isFinite(dist) || dist < MIN_SCROLL_SWIPE_DIST_PX || durMs < MIN_SCROLL_SWIPE_DURATION_MS) {
            return "short/zero-delta swipe rejected in " + contextLabel;
        }
        return null;
    }

    static Double parseFiniteDoubleOrNull(Object val) {
        if (val == null || val instanceof Boolean) {
            return null;
        }
        final double d;
        if (val instanceof Number) {
            d = ((Number) val).doubleValue();
        } else if (val instanceof String) {
            String s = (String) val;
            if (!STRICT_DECIMAL_DOUBLE_RE.matcher(s).matches()) {
                return null;
            }
            try {
                d = Double.parseDouble(s);
            } catch (NumberFormatException ignored) {
                return null;
            }
        } else {
            return null;
        }
        return Double.isFinite(d) ? d : null;
    }

    static Long parseStrictIntegralLongOrNull(Object val) {
        return parseStrictIntegralLongOrNull(val, false);
    }

    static Long parseStrictIntegralLongOrNull(Object val, boolean allowString) {
        if (val == null || val instanceof Boolean) {
            return null;
        }
        if (val instanceof Byte || val instanceof Short || val instanceof Integer || val instanceof Long) {
            return ((Number) val).longValue();
        }
        if (val instanceof BigInteger) {
            try {
                return ((BigInteger) val).longValueExact();
            } catch (ArithmeticException ignored) {
                return null;
            }
        }
        if (val instanceof BigDecimal) {
            try {
                return ((BigDecimal) val).longValueExact();
            } catch (ArithmeticException ignored) {
                return null;
            }
        }
        if (val instanceof Float || val instanceof Double) {
            double d = ((Number) val).doubleValue();
            if (!Double.isFinite(d) || Math.rint(d) != d || d < Long.MIN_VALUE || d >= 0x1.0p63) {
                return null;
            }
            return (long) d;
        }
        if (allowString && val instanceof String) {
            String s = ((String) val).trim();
            if (!STRICT_ASCII_INT_RE.matcher(s).matches()) {
                return null;
            }
            try {
                return Long.parseLong(s);
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }
}
