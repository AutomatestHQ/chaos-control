package org.automatest.chaoscontrol;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * API 31-36 progressive VirtualDisplay flag ladder (#150, SCS-CTL-E1).
 *
 * <p>Pure Java (java.* only) so the JVM harness can test it. The service passes a {@link Creator}
 * that calls {@code DisplayManager.createVirtualDisplay}. A {@link SecurityException} such as
 * "Requires ADD_TRUSTED_DISPLAY" on Android 15/16 drops to the next rung instead of crashing
 * {@code start_bg}; trusted / own-display-group flags are never hard-coded without that fallback.
 * All-black frames from {@code FLAG_SECURE} windows are classified as
 * {@code SECURE_SURFACE_PROTECTED}; there is never a fallback onto Display 0.
 */
public final class VirtualDisplayFlagNegotiator {
    public static final int FLAG_PUBLIC = 1;
    public static final int FLAG_OWN_CONTENT_ONLY = 1 << 3;
    public static final int FLAG_SUPPORTS_TOUCH = 1 << 6;
    public static final int FLAG_ROTATES_WITH_CONTENT = 1 << 7;
    public static final int FLAG_DESTROY_CONTENT_ON_REMOVAL = 1 << 8;
    public static final int FLAG_TRUSTED = 1 << 10;
    public static final int FLAG_OWN_DISPLAY_GROUP = 1 << 11;
    public static final int FLAG_ALWAYS_UNLOCKED = 1 << 12;
    public static final int FLAG_TOUCH_FEEDBACK_DISABLED = 1 << 13;
    public static final int FLAG_OWN_FOCUS = 1 << 14;
    public static final int FLAG_STEAL_TOP_FOCUS_DISABLED = 1 << 16;

    public static final String SECURE_SURFACE_PROTECTED = "SECURE_SURFACE_PROTECTED";
    public static final String FRAME_OK = "OK";
    public static final String NO_VIRTUAL_DISPLAY = "NO_VIRTUAL_DISPLAY";
    public static final String TRUSTED_DISPLAY_DENIED = "TRUSTED_DISPLAY_DENIED";
    public static final String SECURITY_DENIED = "SECURITY_DENIED";

    /** Factory seam for {@code createVirtualDisplay(name, w, h, dpi, surface, flags)}. */
    public interface Creator<T> {
        T create(int flags) throws SecurityException;
    }

    /** One negotiated display plus the rungs that were refused. */
    public static final class Result<T> {
        public final T display;
        public final int flags;
        public final int rung;
        public final boolean trusted;
        public final List<String> fallbacks;

        Result(T display, int flags, int rung, List<String> fallbacks) {
            this.display = display;
            this.flags = flags;
            this.rung = rung;
            this.trusted = (flags & FLAG_TRUSTED) != 0;
            this.fallbacks = Collections.unmodifiableList(new ArrayList<>(fallbacks));
        }
    }

    /** Thrown when every rung refused; carries a structured error code. */
    public static final class NegotiationException extends IllegalStateException {
        public final String code;
        public final List<String> fallbacks;

        NegotiationException(String code, List<String> fallbacks) {
            super(code + ": " + fallbacks);
            this.code = code;
            this.fallbacks = Collections.unmodifiableList(new ArrayList<>(fallbacks));
        }
    }

    private VirtualDisplayFlagNegotiator() {
    }

    static int baseFlags(int sdk) {
        int f = FLAG_PUBLIC | FLAG_OWN_CONTENT_ONLY | FLAG_SUPPORTS_TOUCH
                | FLAG_ROTATES_WITH_CONTENT | FLAG_DESTROY_CONTENT_ON_REMOVAL;
        if (sdk >= 33) {
            f |= FLAG_TOUCH_FEEDBACK_DISABLED;
        }
        return f;
    }

    /** Ordered flag sets to try, strongest first. API 31-32 have no trusted rung. */
    public static int[] ladder(int sdk) {
        int base = baseFlags(sdk);
        List<Integer> rungs = new ArrayList<>();
        if (sdk >= 34) {
            rungs.add(base | FLAG_TRUSTED | FLAG_OWN_DISPLAY_GROUP | FLAG_ALWAYS_UNLOCKED
                    | FLAG_OWN_FOCUS | FLAG_STEAL_TOP_FOCUS_DISABLED);
        }
        if (sdk >= 33) {
            rungs.add(base | FLAG_TRUSTED | FLAG_OWN_DISPLAY_GROUP | FLAG_ALWAYS_UNLOCKED);
            rungs.add(base | FLAG_TRUSTED);
        }
        rungs.add(base);
        int[] out = new int[rungs.size()];
        for (int i = 0; i < out.length; i++) {
            out[i] = rungs.get(i);
        }
        return out;
    }

    /** Android 16 (API 36) freezes idle untrusted displays; keep-alive pulses are required. */
    public static boolean needsIdleKeepalive(int sdk, boolean trusted) {
        return sdk >= 36 || trusted;
    }

    public static String classifySecurityException(Throwable t) {
        String msg = t == null || t.getMessage() == null ? "" : t.getMessage().toUpperCase(Locale.ROOT);
        if (msg.contains("ADD_TRUSTED_DISPLAY") || msg.contains("TRUSTED")) {
            return TRUSTED_DISPLAY_DENIED;
        }
        return SECURITY_DENIED;
    }

    public static <T> Result<T> negotiate(int sdk, Creator<T> creator) {
        List<String> fallbacks = new ArrayList<>();
        int[] rungs = ladder(sdk);
        for (int i = 0; i < rungs.length; i++) {
            try {
                T d = creator.create(rungs[i]);
                if (d != null) {
                    return new Result<>(d, rungs[i], i, fallbacks);
                }
                fallbacks.add("rung" + i + ":" + NO_VIRTUAL_DISPLAY);
            } catch (SecurityException se) {
                fallbacks.add("rung" + i + ":" + classifySecurityException(se));
            }
        }
        throw new NegotiationException(NO_VIRTUAL_DISPLAY, fallbacks);
    }

    /**
     * Classify an ARGB frame. A frame whose sampled pixels are all near-black is the FLAG_SECURE
     * blackout (protected content), never a frame to retry on Display 0.
     */
    public static String classifyFrame(int[] argb, int width, int height) {
        if (argb == null || width <= 0 || height <= 0 || argb.length < width * height) {
            return FRAME_OK;
        }
        int stepX = Math.max(1, width / 32);
        int stepY = Math.max(1, height / 32);
        for (int y = 0; y < height; y += stepY) {
            int row = y * width;
            for (int x = 0; x < width; x += stepX) {
                int p = argb[row + x];
                int r = (p >> 16) & 0xFF;
                int g = (p >> 8) & 0xFF;
                int b = p & 0xFF;
                if (r > 8 || g > 8 || b > 8) {
                    return FRAME_OK;
                }
            }
        }
        return SECURE_SURFACE_PROTECTED;
    }
}
