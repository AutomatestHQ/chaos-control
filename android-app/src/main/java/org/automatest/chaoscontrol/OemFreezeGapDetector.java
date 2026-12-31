package org.automatest.chaoscontrol;

/**
 * Pure-JDK-17 post-freeze heartbeat-gap detector (#405, Owner Decision P2).
 *
 * <p>A scheduled 20s timer that fires after a wall-clock jump exceeding
 * {@link #FREEZE_GAP_THRESHOLD_MS} (45s) indicates the process was frozen in a cgroup
 * (e.g. OxygenOS / ColorOS {@code OplusHansManager} OFreezer). Emits structured
 * {@link #ERROR_CODE} so ChaosRelayService logs an audit entry, triggers immediate
 * socket health probe/reconnect, and surfaces the inline OEM guidance card (ADR-003 zero popups).
 */
public final class OemFreezeGapDetector {
    public static final long EXPECTED_INTERVAL_MS = 20_000L;
    public static final long MIN_HEALTHY_INTERVAL_MS = 10_000L;
    public static final long FREEZE_GAP_THRESHOLD_MS = 45_000L;
    public static final String ERROR_CODE = "OEM_FREEZE_DETECTED";

    public static final class GapResult {
        public final boolean freezeDetected;
        public final long gapMs;
        public final String errorCode;

        public GapResult(boolean freezeDetected, long gapMs, String errorCode) {
            this.freezeDetected = freezeDetected;
            this.gapMs = gapMs;
            this.errorCode = errorCode;
        }
    }

    public static final int HEALTHY_TICKS_TO_CLEAR = 3;
    private final long thresholdMs;
    private long lastTickWallMs = -1L;
    private int freezeCount = 0;
    private int consecutiveHealthyTicks = 0;
    private long lastFreezeGapMs = 0L;
    private long lastFreezeAtMs = 0L;

    public OemFreezeGapDetector() {
        this(FREEZE_GAP_THRESHOLD_MS);
    }

    public OemFreezeGapDetector(long thresholdMs) {
        this.thresholdMs = Math.max(1_000L, thresholdMs);
    }

    public synchronized void reset(long initialWallMs) {
        this.lastTickWallMs = initialWallMs;
    }

    public synchronized GapResult recordTick(long nowWallMs) {
        if (lastTickWallMs < 0L) {
            lastTickWallMs = nowWallMs;
            return new GapResult(false, 0L, "");
        }
        long gap = nowWallMs - lastTickWallMs;
        lastTickWallMs = nowWallMs;
        // Ignore backward NTP clock adjustments; only flag forward jumps > thresholdMs.
        if (gap > thresholdMs) {
            freezeCount++;
            consecutiveHealthyTicks = 0;
            lastFreezeGapMs = gap;
            lastFreezeAtMs = nowWallMs;
            return new GapResult(true, gap, ERROR_CODE);
        }
        if (gap >= MIN_HEALTHY_INTERVAL_MS) {
            consecutiveHealthyTicks++;
        }
        return new GapResult(false, Math.max(0L, gap), "");
    }

    public synchronized boolean shouldClearFreezeWarning() {
        return consecutiveHealthyTicks >= HEALTHY_TICKS_TO_CLEAR;
    }

    public synchronized int freezeCount() {
        return freezeCount;
    }

    public synchronized long lastFreezeGapMs() {
        return lastFreezeGapMs;
    }

    public synchronized long lastFreezeAtMs() {
        return lastFreezeAtMs;
    }

    public synchronized boolean hasDetectedFreeze() {
        return freezeCount > 0;
    }
}
