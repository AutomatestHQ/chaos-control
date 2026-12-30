package org.automatest.chaoscontrol;

import java.util.Objects;

/**
 * Pure-JDK-17 thread-safe state machine managing ChaosRelayService's reconnect flag
 * generation, active/authenticated socket ownership, loop fencing, network fingerprint
 * diff filtering, exponential backoff with jitter, and remote disconnect teardown
 * (zero Android or org.json dependencies for direct JDK 17 concurrency testing).
 */
final class RelayReconnectStateMachine {
    static final class NetworkFingerprint {
        static final int TRANSPORT_WIFI = 1;
        static final int TRANSPORT_CELLULAR = 2;
        static final int TRANSPORT_ETHERNET = 4;
        static final int TRANSPORT_VPN = 8;

        private static final NetworkFingerprint OFFLINE = new NetworkFingerprint(-1L, 0, false, false);

        final long networkHandle;
        final int transportMask;
        final boolean validated;
        final boolean connected;

        NetworkFingerprint(long networkHandle, int transportMask, boolean validated, boolean connected) {
            this.networkHandle = networkHandle;
            this.transportMask = transportMask;
            this.validated = validated;
            this.connected = connected;
        }

        static NetworkFingerprint offline() {
            return OFFLINE;
        }

        boolean isUsable() {
            return connected && validated;
        }

        boolean isWifiOrEthernet() {
            return (transportMask & (TRANSPORT_WIFI | TRANSPORT_ETHERNET)) != 0;
        }

        boolean isCellularOnly() {
            return (transportMask & TRANSPORT_CELLULAR) != 0 && !isWifiOrEthernet();
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof NetworkFingerprint)) return false;
            NetworkFingerprint that = (NetworkFingerprint) o;
            return networkHandle == that.networkHandle
                    && transportMask == that.transportMask
                    && validated == that.validated
                    && connected == that.connected;
        }

        @Override
        public int hashCode() {
            return Objects.hash(networkHandle, transportMask, validated, connected);
        }

        @Override
        public String toString() {
            return "NetworkFingerprint{handle=" + networkHandle
                    + ", mask=" + transportMask
                    + ", validated=" + validated
                    + ", connected=" + connected + "}";
        }
    }

    static final class NetworkChangeDecision {
        enum Action {
            IGNORED,
            OFFLINE,
            DEBOUNCE_PENDING,
            WAKE_RESET,
            WAKE_NO_RESET
        }

        final Action action;
        final boolean shouldWake;
        final boolean shouldResetBackoff;
        final boolean offline;
        final Object threadToInterrupt;

        NetworkChangeDecision(
                Action action,
                boolean shouldWake,
                boolean shouldResetBackoff,
                boolean offline,
                Object threadToInterrupt
        ) {
            this.action = action;
            this.shouldWake = shouldWake;
            this.shouldResetBackoff = shouldResetBackoff;
            this.offline = offline;
            this.threadToInterrupt = threadToInterrupt;
        }
    }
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

    static final long[] BACKOFF_SCHEDULE_MS = {
            1_000L, 2_000L, 4_000L, 8_000L, 15_000L, 30_000L, 60_000L, 120_000L
    };
    static final long MIN_RECONNECT_BACKOFF_MS = 1_000L;
    static final long MAX_RECONNECT_BACKOFF_MS = 120_000L;
    static final long STABLE_SESSION_RESET_MS = 15_000L;
    static final double BACKOFF_JITTER_FRACTION = 0.25d;
    static final long NETWORK_CHANGE_DEBOUNCE_MS = 1_500L;
    static final long MAX_RESET_INTERVAL_MS = 30_000L;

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
        int idx = Math.max(0, Math.min(BACKOFF_SCHEDULE_MS.length - 1, attempt));
        long base = BACKOFF_SCHEDULE_MS[idx];
        double clampedJitter = Double.isFinite(jitterUnit)
                ? Math.max(0.0d, Math.min(1.0d, jitterUnit))
                : 0.5d;
        long jittered = Math.round(base * (0.75d + 0.50d * clampedJitter));
        return Math.max(MIN_RECONNECT_BACKOFF_MS, Math.min(MAX_RECONNECT_BACKOFF_MS, jittered));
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
    private boolean manualRetryRequested = false;
    private boolean attemptReset = false;
    private boolean offline = false;
    private NetworkFingerprint committedFingerprint = null;
    private NetworkFingerprint pendingFingerprint = null;
    private long pendingFingerprintSinceMs = -1L;
    private long lastBackoffResetMs = Long.MIN_VALUE;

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
                manualRetryRequested = false;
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
     * Filters Android NetworkCallback churn using value equality on NetworkFingerprint,
     * enters NO_NETWORK standby on loss/unvalidated, wakes immediately on OFFLINE->VALIDATED,
     * and enforces 1500ms debounce + max 1 backoff reset / 30s on VALIDATED->VALIDATED switches.
     */
    NetworkChangeDecision onNetworkFingerprintChanged(NetworkFingerprint next, long nowMs) {
        NetworkFingerprint eff = next == null ? NetworkFingerprint.offline() : next;
        synchronized (lock) {
            if (eff.equals(committedFingerprint)) {
                pendingFingerprint = null;
                pendingFingerprintSinceMs = -1L;
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.IGNORED, false, false, offline, null);
            }
            if (!eff.isUsable()) {
                committedFingerprint = eff;
                pendingFingerprint = null;
                pendingFingerprintSinceMs = -1L;
                offline = true;
                networkWakeRequested = false;
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.OFFLINE, false, false, true, null);
            }
            boolean wasOffline = (committedFingerprint == null || !committedFingerprint.isUsable());
            if (wasOffline) {
                committedFingerprint = eff;
                pendingFingerprint = null;
                pendingFingerprintSinceMs = -1L;
                offline = false;
                lastBackoffResetMs = nowMs;
                attemptReset = true;
                Object wake = null;
                if (running && (activeSocket == null || activeSocket != authedSocket)) {
                    networkWakeRequested = true;
                    wake = loopThread;
                }
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.WAKE_RESET, true, true, false, wake);
            }
            // VALIDATED -> different VALIDATED: require 1500ms debounce and 30s reset throttle.
            if (!eff.equals(pendingFingerprint)) {
                pendingFingerprint = eff;
                pendingFingerprintSinceMs = nowMs;
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.DEBOUNCE_PENDING, false, false, false, null);
            }
            if (pendingFingerprintSinceMs < 0L || (nowMs - pendingFingerprintSinceMs) < NETWORK_CHANGE_DEBOUNCE_MS) {
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.DEBOUNCE_PENDING, false, false, false, null);
            }
            return commitPendingLocked(nowMs);
        }
    }

    NetworkChangeDecision onNetworkLost(long lostNetworkHandle, long nowMs) {
        synchronized (lock) {
            if (pendingFingerprint != null && pendingFingerprint.networkHandle == lostNetworkHandle) {
                pendingFingerprint = null;
                pendingFingerprintSinceMs = -1L;
            }
            if (committedFingerprint != null
                    && committedFingerprint.networkHandle != lostNetworkHandle) {
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.IGNORED, false, false, offline, null);
            }
            committedFingerprint = NetworkFingerprint.offline();
            pendingFingerprint = null;
            pendingFingerprintSinceMs = -1L;
            offline = true;
            networkWakeRequested = false;
            return new NetworkChangeDecision(
                    NetworkChangeDecision.Action.OFFLINE, false, false, true, null);
        }
    }

    boolean hasPendingNetworkChange() {
        synchronized (lock) {
            return pendingFingerprint != null;
        }
    }

    NetworkChangeDecision flushPendingNetworkChange(long nowMs) {
        synchronized (lock) {
            if (pendingFingerprint == null || pendingFingerprintSinceMs < 0L) {
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.IGNORED, false, false, offline, null);
            }
            if ((nowMs - pendingFingerprintSinceMs) < NETWORK_CHANGE_DEBOUNCE_MS) {
                return new NetworkChangeDecision(
                        NetworkChangeDecision.Action.DEBOUNCE_PENDING, false, false, offline, null);
            }
            return commitPendingLocked(nowMs);
        }
    }

    private NetworkChangeDecision commitPendingLocked(long nowMs) {
        NetworkFingerprint target = pendingFingerprint;
        pendingFingerprint = null;
        pendingFingerprintSinceMs = -1L;
        if (target == null || target.equals(committedFingerprint)) {
            return new NetworkChangeDecision(
                    NetworkChangeDecision.Action.IGNORED, false, false, offline, null);
        }
        committedFingerprint = target;
        offline = !target.isUsable();
        if (offline) {
            networkWakeRequested = false;
            return new NetworkChangeDecision(
                    NetworkChangeDecision.Action.OFFLINE, false, false, true, null);
        }
        boolean canReset = lastBackoffResetMs == Long.MIN_VALUE
                || nowMs < lastBackoffResetMs
                || (nowMs - lastBackoffResetMs) >= MAX_RESET_INTERVAL_MS;
        if (canReset) {
            lastBackoffResetMs = nowMs;
            attemptReset = true;
        }
        Object wake = null;
        if (running && (activeSocket == null || activeSocket != authedSocket)) {
            networkWakeRequested = true;
            wake = loopThread;
        }
        return new NetworkChangeDecision(
                canReset ? NetworkChangeDecision.Action.WAKE_RESET : NetworkChangeDecision.Action.WAKE_NO_RESET,
                true,
                canReset,
                false,
                wake);
    }

    Object requestManualRetry() {
        synchronized (lock) {
            attemptReset = true;
            manualRetryRequested = true;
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

    boolean consumeManualRetry() {
        synchronized (lock) {
            boolean was = manualRetryRequested;
            manualRetryRequested = false;
            return was;
        }
    }

    boolean isOffline() {
        synchronized (lock) {
            return offline;
        }
    }

    NetworkFingerprint currentFingerprint() {
        synchronized (lock) {
            return committedFingerprint;
        }
    }

    /**
     * Legacy signal for direct tests; production NetworkCallback uses onNetworkFingerprintChanged().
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
            manualRetryRequested = false;
            attemptReset = false;
            offline = (committedFingerprint != null && !committedFingerprint.isUsable());
            pendingFingerprint = null;
            pendingFingerprintSinceMs = -1L;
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

    Object pendingUnauthedSocket() {
        synchronized (lock) {
            if (activeSocket != null && activeSocket != authedSocket) {
                return activeSocket;
            }
            return null;
        }
    }

    Object authedSocket() {
        synchronized (lock) {
            return authedSocket;
        }
    }
}
