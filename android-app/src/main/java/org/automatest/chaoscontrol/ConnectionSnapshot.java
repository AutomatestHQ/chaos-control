package org.automatest.chaoscontrol;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;

/**
 * Pure-JDK-17 single source of truth driving both Card 2 (relay controls) and
 * Card 3 (connected devices & honest empty states) for Issue #366.
 * Mathematically guarantees {@code OFFLINE + Disconnect} is impossible and that
 * {@code "No computer connected yet"} renders if and only if
 * {@code state == State.CONNECTED && remotePeers.isEmpty()}.
 */
public final class ConnectionSnapshot {
    public enum State {
        STOPPED,
        NO_NETWORK,
        FETCHING_ROUTE,
        CONNECTING,
        AUTHENTICATING,
        BACKOFF,
        CONNECTED,
        STOPPING
    }

    public static final class PeerView {
        public final String deviceId;
        public final String nickname;
        public final String platform;
        public final String slot;
        public final String transport;
        public final boolean online;
        public final boolean disconnectedByUser;
        public final long lastSeenMs;
        public final boolean cachedOnly;
        public final boolean isSelf;

        public PeerView(
                String deviceId,
                String nickname,
                String platform,
                String slot,
                String transport,
                boolean online,
                boolean disconnectedByUser,
                long lastSeenMs,
                boolean cachedOnly,
                boolean isSelf
        ) {
            this.deviceId = (deviceId == null) ? "" : deviceId;
            this.nickname = (nickname == null) ? "" : nickname;
            this.platform = (platform == null) ? "" : platform;
            this.slot = (slot == null) ? "" : slot;
            this.transport = (transport == null) ? "" : transport;
            this.online = online;
            this.disconnectedByUser = disconnectedByUser;
            this.lastSeenMs = lastSeenMs;
            this.cachedOnly = cachedOnly;
            this.isSelf = isSelf;
        }

        public String normalizedDeviceId() {
            return deviceId.trim().toLowerCase(Locale.ROOT);
        }

        public boolean isLiveOnline() {
            return online && !disconnectedByUser;
        }
    }

    public final State state;
    public final int retryInSeconds;
    public final List<PeerView> allPeers;
    public final List<PeerView> remotePeers;
    public final PeerView selfPeer;

    public ConnectionSnapshot(State state, List<PeerView> rawPeers) {
        this(state, 0, rawPeers);
    }

    public ConnectionSnapshot(State state, int retryInSeconds, List<PeerView> rawPeers) {
        this.state = (state == null) ? State.STOPPED : state;
        this.retryInSeconds = Math.max(0, retryInSeconds);
        this.allPeers = deduplicatePeers(rawPeers);
        List<PeerView> remotes = new ArrayList<>();
        PeerView foundSelf = null;
        for (PeerView p : this.allPeers) {
            if (p.isSelf) {
                if (foundSelf == null) {
                    foundSelf = p;
                }
            } else {
                remotes.add(p);
            }
        }
        this.remotePeers = Collections.unmodifiableList(remotes);
        this.selfPeer = foundSelf;
    }

    public static State fromLegacyRelayState(
            String rawState,
            boolean isOffline,
            boolean hasNextRetry
    ) {
        String norm = (rawState == null) ? "" : rawState.trim().toUpperCase(Locale.ROOT);
        switch (norm) {
            case "CONNECTED":
                return State.CONNECTED;
            case "STOPPING":
                return State.STOPPING;
            case "NO_NETWORK":
                return State.NO_NETWORK;
            case "FETCHING_ROUTE":
                return State.FETCHING_ROUTE;
            case "AUTHENTICATING":
                return State.AUTHENTICATING;
            case "CONNECTING":
                return isOffline ? State.NO_NETWORK : State.CONNECTING;
            case "RECONNECTING":
            case "BACKOFF":
                return isOffline ? State.NO_NETWORK : State.BACKOFF;
            case "DISCONNECTED":
            case "STOPPED":
            case "CONFIG NEEDED":
            case "CONFIG_NEEDED":
                return State.STOPPED;
            default:
                if (isOffline) {
                    return State.NO_NETWORK;
                }
                return hasNextRetry ? State.BACKOFF : State.STOPPED;
        }
    }

    public static List<PeerView> deduplicatePeers(List<PeerView> rawPeers) {
        if (rawPeers == null || rawPeers.isEmpty()) {
            return Collections.emptyList();
        }
        LinkedHashMap<String, PeerView> byId = new LinkedHashMap<>();
        for (PeerView p : rawPeers) {
            if (p == null) {
                continue;
            }
            String key = p.normalizedDeviceId();
            if (key.isEmpty()) {
                continue;
            }
            PeerView existing = byId.get(key);
            if (existing == null || shouldReplace(existing, p)) {
                byId.put(key, p);
            }
        }
        return Collections.unmodifiableList(new ArrayList<>(byId.values()));
    }

    private static boolean shouldReplace(PeerView existing, PeerView candidate) {
        if (candidate.lastSeenMs > existing.lastSeenMs) {
            return true;
        }
        if (candidate.lastSeenMs < existing.lastSeenMs) {
            return false;
        }
        if (existing.cachedOnly && !candidate.cachedOnly) {
            return true;
        }
        if (!existing.cachedOnly && candidate.cachedOnly) {
            return false;
        }
        return candidate.isLiveOnline() && !existing.isLiveOnline();
    }

    public List<PeerView> remotePeers() {
        return remotePeers;
    }

    public List<PeerView> allPeers() {
        return allPeers;
    }

    public PeerView selfPeer() {
        return selfPeer;
    }

    private boolean isInFlightConnect() {
        return state == State.FETCHING_ROUTE
                || state == State.CONNECTING
                || state == State.AUTHENTICATING;
    }

    public String card2PillLabel() {
        switch (state) {
            case CONNECTED:
                return "CONNECTED";
            case CONNECTING:
                return "CONNECTING";
            case FETCHING_ROUTE:
                return "FETCHING ROUTE";
            case AUTHENTICATING:
                return "AUTHENTICATING";
            case BACKOFF:
                return retryInSeconds > 0 ? ("RETRYING IN " + retryInSeconds + "s") : "RETRYING";
            case NO_NETWORK:
                return "NO NETWORK";
            case STOPPING:
                return "STOPPING";
            case STOPPED:
            default:
                return "STOPPED";
        }
    }

    public String card2PrimaryActionLabel() {
        switch (state) {
            case CONNECTED:
                return "Stop Agent Relay";
            case FETCHING_ROUTE:
            case CONNECTING:
            case AUTHENTICATING:
                return "Cancel";
            case BACKOFF:
            case NO_NETWORK:
                return "Stop";
            case STOPPING:
                return "Stopping...";
            case STOPPED:
            default:
                return "Start Agent Relay";
        }
    }

    public boolean isPrimaryActionEnabled() {
        return state != State.STOPPING;
    }

    public boolean isSelfActionEnabled() {
        return state != State.STOPPING;
    }

    public boolean showRetryNowButton() {
        return state == State.BACKOFF || state == State.NO_NETWORK;
    }

    public String selfCardPillLabel() {
        switch (state) {
            case CONNECTED:
                return "ONLINE";
            case FETCHING_ROUTE:
            case CONNECTING:
            case AUTHENTICATING:
                return "CONNECTING";
            case BACKOFF:
                return "RETRYING";
            case NO_NETWORK:
                return "NO NETWORK";
            case STOPPING:
                return "STOPPING";
            case STOPPED:
            default:
                return "OFFLINE";
        }
    }

    public String selfCardActionLabel() {
        switch (state) {
            case CONNECTED:
                return "Disconnect";
            case FETCHING_ROUTE:
            case CONNECTING:
            case AUTHENTICATING:
                return "Cancel";
            case BACKOFF:
            case NO_NETWORK:
                return "Stop";
            case STOPPING:
                return "Stopping...";
            case STOPPED:
            default:
                return "Reconnect";
        }
    }

    public boolean shouldShowNoComputerConnectedYet() {
        return state == State.CONNECTED && remotePeers.isEmpty();
    }

    public String emptyRemoteStateTitle() {
        if (state == State.CONNECTED) {
            return remotePeers.isEmpty() ? "No computer connected yet" : "";
        }
        if (state == State.BACKOFF) {
            return "Relay unreachable";
        }
        if (isInFlightConnect()) {
            return "Syncing paired devices\u2026";
        }
        if (state == State.NO_NETWORK) {
            return "No validated network";
        }
        return "Relay stopped";
    }

    public String emptyRemoteStateSubtitle() {
        if (state == State.CONNECTED) {
            return remotePeers.isEmpty()
                    ? "Run ./chaos-control enroll-desktop --nickname desktop"
                    : "";
        }
        if (state == State.BACKOFF) {
            return retryInSeconds > 0
                    ? ("Retrying in " + retryInSeconds + "s - cached peers shown as unreachable")
                    : "Retrying shortly - cached peers shown as unreachable";
        }
        if (isInFlightConnect()) {
            return "Waiting for relay connection";
        }
        if (state == State.NO_NETWORK) {
            return "Waiting for Wi-Fi or cellular connectivity";
        }
        return "Start Agent Relay to sync paired devices";
    }

    public boolean shouldRunBackgroundDevicesPoll() {
        return state == State.CONNECTED;
    }

    public String peerPillLabel(PeerView peer) {
        if (state != State.CONNECTED) {
            return isInFlightConnect() ? "SYNCING" : "UNREACHABLE";
        }
        return (peer != null && peer.isLiveOnline()) ? "ONLINE" : "OFFLINE";
    }
}
