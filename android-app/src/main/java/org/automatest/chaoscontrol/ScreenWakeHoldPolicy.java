package org.automatest.chaoscontrol;

/**
 * Pure-JDK-17 scoped screen-stay-awake & wake-and-restore lifecycle controller (#280, #299).
 *
 * Security & safety invariants:
 *   1. Setting defaults to ON (`true`), but when OFF (`false`) never wakes or acquires any hold.
 *   2. Never unlocks a locked screen or bypasses PIN/biometrics/keyguard: waking a sleeping panel
 *      only lights Display 0 so Display Group 0 VirtualDisplays can render, leaving keyguard intact.
 *   3. Restores Display 0 back to sleep ONLY when ChaosControl was the one that woke it
 *      (`wokeDisplayForSession == true`), never turning off a screen the owner already had awake.
 *   4. Bounded max-hold safety ceiling (clamped to [1s, 30m], default 15m matching campaign TTL)
 *      prevents stale connections from pinning the display awake indefinitely.
 *   5. Fail-safe idempotent release on `stop_bg`, disconnect, batch completion/error, toggle OFF,
 *      TTL expiry, or service `onDestroy`.
 *   6. Preserves Display 0 control isolation (`allowMainDisplay` is orthogonal and untouched).
 */
public final class ScreenWakeHoldPolicy {

    public static final boolean DEFAULT_KEEP_SCREEN_AWAKE = true;
    public static final boolean DEFAULT_WAKE_SCREEN_FOR_SESSION = true;
    public static final long MIN_HOLD_MS = 1_000L;
    public static final long DEFAULT_MAX_HOLD_MS = 900_000L;
    public static final long MAX_HOLD_CEILING_MS = 1_800_000L;

    public interface WakeBackend {
        boolean isDeviceAwakeAndUnlocked();
        void acquireScreenHold(long boundedTimeoutMs);
        void releaseScreenHold();

        default boolean isDisplayAwake() {
            return isDeviceAwakeAndUnlocked();
        }

        default boolean wakeDisplayAndAcquireHold(long boundedTimeoutMs) {
            acquireScreenHold(boundedTimeoutMs);
            return true;
        }

        default void restoreDisplaySleep() {
        }
    }

    private final WakeBackend backend;
    private final Object lock = new Object();
    private boolean holdActive = false;
    private boolean wokeDisplayForSession = false;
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

    public static boolean shouldAcquireBatchWakeHold(boolean hasMutatingOrSessionStart) {
        return hasMutatingOrSessionStart;
    }

    public boolean onSessionStart(String reason, boolean settingEnabled, long nowMs, long requestedMaxHoldMs) {
        return onSessionStart(reason, settingEnabled, false, nowMs, requestedMaxHoldMs);
    }

    public boolean onSessionStart(
            String reason,
            boolean keepAwakeEnabled,
            boolean wakeIfAsleepEnabled,
            long nowMs,
            long requestedMaxHoldMs) {
        synchronized (lock) {
            if (!keepAwakeEnabled && !wakeIfAsleepEnabled) {
                releaseLocked();
                return false;
            }
            long boundedMs = clampHoldMs(requestedMaxHoldMs);
            if (backend.isDisplayAwake()) {
                if (!keepAwakeEnabled || (!wokeDisplayForSession && !backend.isDeviceAwakeAndUnlocked())) {
                    releaseLocked();
                    return false;
                }
                backend.acquireScreenHold(boundedMs);
                holdActive = true;
                if (!wokeDisplayForSession) {
                    holdExpiresAtMs = nowMs + boundedMs;
                } else {
                    holdExpiresAtMs = nowMs + boundedMs;
                }
                activeReason = reason == null ? "session" : reason;
                return true;
            }
            if (!wakeIfAsleepEnabled) {
                releaseLocked();
                return false;
            }
            boolean woke = false;
            try {
                woke = backend.wakeDisplayAndAcquireHold(boundedMs);
            } catch (Throwable ignored) {
                woke = false;
            }
            if (!woke) {
                releaseLocked();
                return false;
            }
            holdActive = true;
            wokeDisplayForSession = true;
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
            boolean stillValid = wokeDisplayForSession
                    ? backend.isDisplayAwake()
                    : backend.isDeviceAwakeAndUnlocked();
            if (nowMs >= holdExpiresAtMs || !stillValid) {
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

    public boolean wokeDisplayForSession() {
        synchronized (lock) {
            return holdActive && wokeDisplayForSession;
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
        boolean wasWoken = wokeDisplayForSession;
        holdActive = false;
        wokeDisplayForSession = false;
        holdExpiresAtMs = 0L;
        activeReason = "";
        if (wasActive) {
            try {
                backend.releaseScreenHold();
            } catch (Throwable ignored) {
                // Fail-safe release must never propagate into teardown paths.
            }
        }
        if (wasWoken) {
            try {
                backend.restoreDisplaySleep();
            } catch (Throwable ignored) {
                // Fail-safe sleep restore must never propagate into teardown paths.
            }
        }
    }
}
