package org.automatest.chaoscontrol;

/**
 * Pure-JDK-17 scoped screen-stay-awake lifecycle controller for active Android remote sessions (#280).
 *
 * Security & safety invariants:
 *   1. Setting defaults to ON (`true`), but when OFF (`false`) never acquires any wake hold.
 *   2. Never unlocks a locked screen or wakes an already-sleeping screen: acquisition is permitted
 *      only when the device is already awake and unlocked (`backend.isDeviceAwakeAndUnlocked()`).
 *   3. Bounded max-hold safety ceiling (clamped to [1s, 30m], default 15m matching campaign TTL)
 *      prevents stale connections from pinning the display awake indefinitely.
 *   4. Fail-safe idempotent release on `stop_bg`, disconnect, batch completion/error, toggle OFF,
 *      or service `onDestroy`.
 *   5. Preserves Display 0 control isolation (`allowMainDisplay` is orthogonal and untouched).
 */
public final class ScreenWakeHoldPolicy {

    public static final boolean DEFAULT_KEEP_SCREEN_AWAKE = true;
    public static final long MIN_HOLD_MS = 1_000L;
    public static final long DEFAULT_MAX_HOLD_MS = 900_000L;
    public static final long MAX_HOLD_CEILING_MS = 1_800_000L;

    public interface WakeBackend {
        boolean isDeviceAwakeAndUnlocked();
        void acquireScreenHold(long boundedTimeoutMs);
        void releaseScreenHold();
    }

    private final WakeBackend backend;
    private final Object lock = new Object();
    private boolean holdActive = false;
    private long holdExpiresAtMs = 0L;
    private String activeReason = "";

    public ScreenWakeHoldPolicy(WakeBackend backend) {
        if (backend == null) {
            throw new IllegalArgumentException("WakeBackend must not be null");
        }
        this.backend = backend;
    }

    public static long clampHoldMs(long requestedMs) {
        if (requestedMs <= 0L) {
            return DEFAULT_MAX_HOLD_MS;
        }
        return Math.max(MIN_HOLD_MS, Math.min(MAX_HOLD_CEILING_MS, requestedMs));
    }

    public static boolean shouldAcquireBatchWakeHold(
            boolean hasMutatingOrSessionStart,
            boolean stopBgOnComplete
    ) {
        return hasMutatingOrSessionStart || stopBgOnComplete;
    }

    public boolean onSessionStart(String reason, boolean settingEnabled, long nowMs, long requestedMaxHoldMs) {
        synchronized (lock) {
            if (!settingEnabled) {
                releaseLocked();
                return false;
            }
            if (!backend.isDeviceAwakeAndUnlocked()) {
                releaseLocked();
                return false;
            }
            long boundedMs = clampHoldMs(requestedMaxHoldMs);
            backend.acquireScreenHold(boundedMs);
            holdActive = true;
            holdExpiresAtMs = nowMs + boundedMs;
            activeReason = reason == null ? "session" : reason;
            return true;
        }
    }

    public boolean onSessionActivity(boolean settingEnabled, long nowMs, long requestedMaxHoldMs) {
        synchronized (lock) {
            if (!settingEnabled) {
                releaseLocked();
                return false;
            }
            if (!holdActive) {
                return false;
            }
            if (nowMs >= holdExpiresAtMs || !backend.isDeviceAwakeAndUnlocked()) {
                releaseLocked();
                return false;
            }
            long boundedMs = clampHoldMs(requestedMaxHoldMs);
            backend.acquireScreenHold(boundedMs);
            holdExpiresAtMs = nowMs + boundedMs;
            return true;
        }
    }

    public void onSessionEnd(String reason) {
        synchronized (lock) {
            releaseLocked();
        }
    }

    public void onDisconnect() {
        synchronized (lock) {
            releaseLocked();
        }
    }

    public void onDestroy() {
        synchronized (lock) {
            releaseLocked();
        }
    }

    public void onSettingChanged(boolean settingEnabled) {
        synchronized (lock) {
            if (!settingEnabled) {
                releaseLocked();
            }
        }
    }

    public boolean checkExpiry(long nowMs) {
        synchronized (lock) {
            if (holdActive && nowMs >= holdExpiresAtMs) {
                releaseLocked();
                return true;
            }
            return false;
        }
    }

    public boolean isHoldActive(long nowMs) {
        synchronized (lock) {
            if (holdActive && nowMs >= holdExpiresAtMs) {
                releaseLocked();
            }
            return holdActive;
        }
    }

    public long holdExpiresAtMs() {
        synchronized (lock) {
            return holdActive ? holdExpiresAtMs : 0L;
        }
    }

    public String activeReason() {
        synchronized (lock) {
            return holdActive ? activeReason : "";
        }
    }

    private void releaseLocked() {
        boolean wasActive = holdActive;
        holdActive = false;
        holdExpiresAtMs = 0L;
        activeReason = "";
        if (wasActive) {
            try {
                backend.releaseScreenHold();
            } catch (Throwable ignored) {
                // Fail-safe release must never propagate into teardown paths.
            }
        }
    }
}
