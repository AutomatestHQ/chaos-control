package org.automatest.chaoscontrol;

/**
 * Pure-JDK-17 thread-safe state machine managing ChaosRelayService's reconnect flag
 * generation, active/authenticated socket ownership, loop fencing, and remote disconnect
 * teardown (zero Android or org.json dependencies for direct JDK 17 concurrency testing).
 */
final class RelayReconnectStateMachine {
    static final class StartDecision {
        final boolean shouldStartLoop;
        final boolean explicitReconnectPending;
        final long explicitReconnectGen;
        final long loopGen;

        StartDecision(
                boolean shouldStartLoop,
                boolean explicitReconnectPending,
                long explicitReconnectGen,
                long loopGen
        ) {
            this.shouldStartLoop = shouldStartLoop;
            this.explicitReconnectPending = explicitReconnectPending;
            this.explicitReconnectGen = explicitReconnectGen;
            this.loopGen = loopGen;
        }
    }

    static final class ConnectParams {
        final long connectReconnectGen;
        final boolean sendReconnect;
        final long authReconnectGen;

        ConnectParams(long connectReconnectGen, boolean sendReconnect) {
            this.connectReconnectGen = connectReconnectGen;
            this.sendReconnect = sendReconnect;
            this.authReconnectGen = sendReconnect ? connectReconnectGen : -1L;
        }
    }

    static final class DisconnectPlan {
        final boolean shouldStop;
        final long disconnectGen;
        final int stopStartId;
        final Object socketToClose;
        final Object threadToInterrupt;

        DisconnectPlan(
                boolean shouldStop,
                long disconnectGen,
                int stopStartId,
                Object socketToClose,
                Object threadToInterrupt
        ) {
            this.shouldStop = shouldStop;
            this.disconnectGen = disconnectGen;
            this.stopStartId = stopStartId;
            this.socketToClose = socketToClose;
            this.threadToInterrupt = threadToInterrupt;
        }
    }

    static final class StopPlan {
        final boolean shouldProceed;
        final long expectedGen;
        final Object socketToClose;
        final Object threadToInterrupt;

        StopPlan(boolean shouldProceed, long expectedGen, Object socketToClose, Object threadToInterrupt) {
            this.shouldProceed = shouldProceed;
            this.expectedGen = expectedGen;
            this.socketToClose = socketToClose;
            this.threadToInterrupt = threadToInterrupt;
        }
    }

    static final long MIN_RECONNECT_BACKOFF_MS = 1_000L;
    static final long MAX_RECONNECT_BACKOFF_MS = 30_000L;
    static final long STABLE_SESSION_RESET_MS = 5_000L;
    static final double BACKOFF_JITTER_FRACTION = 0.25d;

    static int nextAttemptAfterSession(int currentAttempt, long sessionDurationMs) {
        if (sessionDurationMs >= STABLE_SESSION_RESET_MS) {
            return 0;
        }
        if (currentAttempt < 0) {
            return 1;
        }
        return currentAttempt == Integer.MAX_VALUE ? Integer.MAX_VALUE : currentAttempt + 1;
    }

    static long computeReconnectBackoffMs(int attempt, double jitterUnit) {
        int clampedShift = Math.max(0, Math.min(5, attempt));
        long base = Math.min(MAX_RECONNECT_BACKOFF_MS, MIN_RECONNECT_BACKOFF_MS * (1L << clampedShift));
        double clampedJitter = Double.isFinite(jitterUnit)
                ? Math.max(0.0d, Math.min(1.0d, jitterUnit))
                : 0.0d;
        if (base >= MAX_RECONNECT_BACKOFF_MS) {
            // Apply downward jitter at the cap to avoid lockstep reconnect storms during outages.
            long jitterSpan = (long) Math.floor(MAX_RECONNECT_BACKOFF_MS * BACKOFF_JITTER_FRACTION * (1.0d - clampedJitter));
            return Math.max(MIN_RECONNECT_BACKOFF_MS, MAX_RECONNECT_BACKOFF_MS - jitterSpan);
        }
        long jitterMs = (long) Math.floor(base * BACKOFF_JITTER_FRACTION * clampedJitter);
        return Math.max(MIN_RECONNECT_BACKOFF_MS, Math.min(MAX_RECONNECT_BACKOFF_MS, base + jitterMs));
    }

    private final Object lock = new Object();
    private boolean running = false;
    private boolean explicitReconnectPending = false;
    private long explicitReconnectGen = 0L;
    private long loopGen = 0L;
    private int latestStartId = -1;
    private Object loopThread = null;
    private Object activeSocket = null;
    private Object authedSocket = null;
    private long authedAtNanos = 0L;
    private boolean hasAuthedAtNanos = false;
    private boolean networkWakeRequested = false;
    private boolean attemptReset = false;

    StartDecision onActionStart(boolean isExplicitStartAction, int startId) {
        synchronized (lock) {
            latestStartId = startId;
            boolean bumped = false;
            if (isExplicitStartAction) {
                if (activeSocket == null || activeSocket != authedSocket) {
                    explicitReconnectGen++;
                    explicitReconnectPending = true;
                    bumped = true;
                }
            }
            boolean shouldStart = !running;
            if (shouldStart) {
                running = true;
                loopThread = null;
                loopGen++;
                if (!bumped) {
                    // Invalidate stale disconnect/stop generations on START_STICKY restarts too.
                    explicitReconnectGen++;
                }
            }
            return new StartDecision(shouldStart, explicitReconnectPending, explicitReconnectGen, loopGen);
        }
    }

    boolean onLoopThreadCreated(Object thread, long expectedLoopGen) {
        synchronized (lock) {
            if (!running || loopGen != expectedLoopGen) {
                return false;
            }
            loopThread = thread;
            return true;
        }
    }

    boolean isCurrentLoop(Object thread) {
        synchronized (lock) {
            return running && loopThread == thread;
        }
    }

    boolean isActiveSocket(Object thread, Object socket) {
        synchronized (lock) {
            return running && loopThread == thread && activeSocket == socket;
        }
    }

    void onConfigMissing(Object thread) {
        synchronized (lock) {
            if (loopThread == thread) {
                running = false;
            }
        }
    }

    ConnectParams beginConnectAttempt() {
        synchronized (lock) {
            return new ConnectParams(explicitReconnectGen, explicitReconnectPending);
        }
    }

    boolean onSocketCreated(Object thread, Object socket) {
        synchronized (lock) {
            if (!running || loopThread != thread) {
                return false;
            }
            activeSocket = socket;
            if (authedSocket != null && authedSocket != socket) {
                authedSocket = null;
                authedAtNanos = 0L;
                hasAuthedAtNanos = false;
            }
            return true;
        }
    }

    void onAuthed(Object socket, long authReconnectGen) {
        onAuthed(socket, authReconnectGen, System.nanoTime());
    }

    void onAuthed(Object socket, long authReconnectGen, long nowNanos) {
        synchronized (lock) {
            if (socket != null && activeSocket == socket) {
                authedSocket = socket;
                authedAtNanos = nowNanos;
                hasAuthedAtNanos = true;
                networkWakeRequested = false;
                attemptReset = false;
                if (authReconnectGen >= 0L && explicitReconnectGen == authReconnectGen) {
                    explicitReconnectPending = false;
                }
            }
        }
    }

    long consumeAuthedSessionDurationMs(Object socket, long nowNanos) {
        synchronized (lock) {
            if (socket != null && authedSocket == socket && hasAuthedAtNanos) {
                long elapsedMs = Math.max(0L, (nowNanos - authedAtNanos) / 1_000_000L);
                authedAtNanos = 0L;
                hasAuthedAtNanos = false;
                return elapsedMs;
            }
            return 0L;
        }
    }

    Object onLoopIterationExit(Object createdSocket) {
        synchronized (lock) {
            Object toClose = null;
            if (createdSocket != null && activeSocket == createdSocket) {
                toClose = activeSocket;
                activeSocket = null;
            } else if (createdSocket != null) {
                toClose = createdSocket;
            }
            if (createdSocket != null && authedSocket == createdSocket) {
                authedSocket = null;
                authedAtNanos = 0L;
                hasAuthedAtNanos = false;
            }
            return toClose;
        }
    }

    boolean onLoopExit(Object thread) {
        synchronized (lock) {
            return loopThread == thread;
        }
    }

    DisconnectPlan onRemoteDisconnect(Object socket) {
        synchronized (lock) {
            if (activeSocket != socket) {
                return new DisconnectPlan(false, -1L, -1, null, null);
            }
            Object s = activeSocket;
            Object t = loopThread;
            running = false;
            loopGen++;
            explicitReconnectGen++;
            explicitReconnectPending = false;
            activeSocket = null;
            authedSocket = null;
            authedAtNanos = 0L;
            hasAuthedAtNanos = false;
            loopThread = null;
            return new DisconnectPlan(true, explicitReconnectGen, latestStartId, s, t);
        }
    }

    /**
     * Signals a network handoff/availability change. Always marks backoff attempt for reset;
     * when running and not currently authenticated, returns the loop thread so the caller can
     * interrupt a sleeping backoff immediately.
     */
    Object onNetworkChanged() {
        synchronized (lock) {
            attemptReset = true;
            if (!running) {
                return null;
            }
            if (activeSocket == null || activeSocket != authedSocket) {
                networkWakeRequested = true;
                return loopThread;
            }
            return null;
        }
    }

    boolean consumeNetworkWake() {
        synchronized (lock) {
            boolean wasRequested = networkWakeRequested;
            networkWakeRequested = false;
            return wasRequested;
        }
    }

    boolean consumeAttemptReset() {
        synchronized (lock) {
            boolean wasReset = attemptReset;
            attemptReset = false;
            return wasReset;
        }
    }

    boolean isNetworkWakeRequested() {
        synchronized (lock) {
            return networkWakeRequested;
        }
    }

    boolean isAttemptResetPending() {
        synchronized (lock) {
            return attemptReset;
        }
    }

    StopPlan onStopEverything() {
        synchronized (lock) {
            running = false;
            loopGen++;
            explicitReconnectGen++;
            explicitReconnectPending = false;
            networkWakeRequested = false;
            attemptReset = false;
            Object s = activeSocket;
            activeSocket = null;
            authedSocket = null;
            authedAtNanos = 0L;
            hasAuthedAtNanos = false;
            Object t = loopThread;
            loopThread = null;
            return new StopPlan(true, explicitReconnectGen, s, t);
        }
    }

    StopPlan prepareStopForSocket(Object expectedSocket, long expectedGen) {
        synchronized (lock) {
            if (expectedSocket != null && activeSocket != null && activeSocket != expectedSocket) {
                return new StopPlan(false, expectedGen, null, null);
            }
            if (explicitReconnectGen != expectedGen) {
                return new StopPlan(false, expectedGen, null, null);
            }
            Object s = activeSocket;
            activeSocket = null;
            if (authedSocket == s || expectedSocket == null) {
                authedSocket = null;
                authedAtNanos = 0L;
                hasAuthedAtNanos = false;
            }
            Object t = loopThread;
            loopThread = null;
            return new StopPlan(true, expectedGen, s, t);
        }
    }

    boolean isCurrentGeneration(long expectedGen) {
        synchronized (lock) {
            return explicitReconnectGen == expectedGen;
        }
    }

    boolean runIfCurrentGeneration(long expectedGen, Runnable action) {
        synchronized (lock) {
            if (explicitReconnectGen != expectedGen) {
                return false;
            }
            if (action != null) {
                action.run();
            }
            return true;
        }
    }

    // Read-only state snapshots for deterministic JDK 17 behavioral tests.
    boolean isRunning() {
        synchronized (lock) {
            return running;
        }
    }

    boolean isExplicitReconnectPending() {
        synchronized (lock) {
            return explicitReconnectPending;
        }
    }

    long explicitReconnectGen() {
        synchronized (lock) {
            return explicitReconnectGen;
        }
    }

    Object authedSocket() {
        synchronized (lock) {
            return authedSocket;
        }
    }
}
