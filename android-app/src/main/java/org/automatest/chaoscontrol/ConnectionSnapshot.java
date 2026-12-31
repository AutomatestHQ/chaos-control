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
        public final boolean wsConnected;
        public final boolean disconnectedByUser;
        public final long lastSeenMs;
        public final boolean cachedOnly;
        public final boolean isSelf;
        public final String spkiSha256;
        public final String hardwareModel;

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
            this(
                    deviceId,
                    nickname,
                    platform,
                    slot,
                    transport,
                    online,
                    online,
                    disconnectedByUser,
                    lastSeenMs,
                    cachedOnly,
                    isSelf,
                    "",
                    ""
            );
        }

        public PeerView(
                String deviceId,
                String nickname,
                String platform,
                String slot,
                String transport,
                boolean online,
                boolean wsConnected,
                boolean disconnectedByUser,
                long lastSeenMs,
                boolean cachedOnly,
                boolean isSelf,
                String spkiSha256,
                String hardwareModel
        ) {
            this.deviceId = (deviceId == null) ? "" : deviceId;
            this.nickname = (nickname == null) ? "" : nickname;
            this.platform = (platform == null) ? "" : platform;
            this.slot = (slot == null) ? "" : slot;
            this.transport = (transport == null) ? "" : transport;
            this.online = online;
            this.wsConnected = wsConnected;
            this.disconnectedByUser = disconnectedByUser;
            this.lastSeenMs = lastSeenMs;
            this.cachedOnly = cachedOnly;
            this.isSelf = isSelf;
            this.spkiSha256 = (spkiSha256 == null) ? "" : spkiSha256.trim().toLowerCase(Locale.ROOT);
            this.hardwareModel = (hardwareModel == null) ? "" : hardwareModel.trim();
        }

        public String normalizedDeviceId() {
            return deviceId.trim().toLowerCase(Locale.ROOT);
        }

        public String normalizedSlot() {
            return slot.trim().toLowerCase(Locale.ROOT);
        }

        public String normalizedNickname() {
            return nickname.trim().toLowerCase(Locale.ROOT);
        }

        public String normalizedSpkiSha256() {
            return spkiSha256.trim().toLowerCase(Locale.ROOT);
        }

        public boolean isSyntheticSlotId() {
            return normalizedDeviceId().startsWith("slot:");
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
        List<PeerView> merged = new ArrayList<>();
        for (PeerView p : rawPeers) {
            if (p == null) {
                continue;
            }
            if (p.normalizedDeviceId().isEmpty()) {
                continue;
            }
            int matchIdx = -1;
            for (int i = 0; i < merged.size(); i++) {
                if (isSamePeerAlias(merged.get(i), p)) {
                    matchIdx = i;
                    break;
                }
            }
            if (matchIdx < 0) {
                merged.add(p);
                continue;
            }
            PeerView combined = mergePeerAliases(merged.get(matchIdx), p);
            merged.set(matchIdx, combined);
            // Collapse any other entries that became transitively linked by the merged metadata.
            for (int j = merged.size() - 1; j > matchIdx; j--) {
                if (isSamePeerAlias(combined, merged.get(j))) {
                    combined = mergePeerAliases(combined, merged.remove(j));
                    merged.set(matchIdx, combined);
                }
            }
        }
        return Collections.unmodifiableList(merged);
    }

    private static boolean isSamePeerAlias(PeerView a, PeerView b) {
        String idA = a.normalizedDeviceId();
        String idB = b.normalizedDeviceId();
        if (!idA.isEmpty() && idA.equals(idB)) {
            return true;
        }
        String spkiA = a.normalizedSpkiSha256();
        String spkiB = b.normalizedSpkiSha256();
        if (!spkiA.isEmpty() && !spkiB.isEmpty()) {
            return spkiA.equals(spkiB);
        }
        if (!a.isSyntheticSlotId() && !b.isSyntheticSlotId() && !idA.isEmpty() && !idB.isEmpty()) {
            return false;
        }
        String slotA = a.normalizedSlot();
        String slotB = b.normalizedSlot();
        String nickA = a.normalizedNickname();
        String nickB = b.normalizedNickname();
        return !slotA.isEmpty() && !nickA.isEmpty() && slotA.equals(slotB) && nickA.equals(nickB);
    }

    private static PeerView mergePeerAliases(PeerView existing, PeerView candidate) {
        PeerView winner = shouldReplace(existing, candidate) ? candidate : existing;
        PeerView other = (winner == candidate) ? existing : candidate;

        // Prefer non-`slot:` canonical deviceId whenever either alias provides one.
        String chosenDeviceId;
        if (!winner.isSyntheticSlotId()) {
            chosenDeviceId = winner.deviceId;
        } else if (!other.isSyntheticSlotId() && !other.normalizedDeviceId().isEmpty()) {
            chosenDeviceId = other.deviceId;
        } else {
            chosenDeviceId = winner.deviceId;
        }

        // Do not let a stale online=true mask a strictly newer disconnectedByUser=true.
        boolean chosenOnline;
        boolean chosenWs;
        boolean chosenDisc;
        if (winner.disconnectedByUser && winner.lastSeenMs > other.lastSeenMs) {
            chosenOnline = false;
            chosenWs = false;
            chosenDisc = true;
        } else {
            boolean anyLiveOnline = existing.isLiveOnline() || candidate.isLiveOnline();
            chosenOnline = anyLiveOnline || winner.online;
            chosenWs = winner.disconnectedByUser
                    ? false
                    : ((existing.wsConnected && !existing.disconnectedByUser)
                            || (candidate.wsConnected && !candidate.disconnectedByUser)
                            || winner.wsConnected);
            chosenDisc = anyLiveOnline ? false : winner.disconnectedByUser;
        }
        long chosenLastSeen = Math.max(existing.lastSeenMs, candidate.lastSeenMs);
        boolean chosenCached = existing.cachedOnly && candidate.cachedOnly;
        boolean chosenSelf = existing.isSelf || candidate.isSelf;

        String chosenNick = !winner.nickname.trim().isEmpty() ? winner.nickname : other.nickname;
        String chosenPlatform = !winner.platform.trim().isEmpty() ? winner.platform : other.platform;
        String chosenSlot = !winner.slot.trim().isEmpty() ? winner.slot : other.slot;
        String chosenTransport = chooseRicherTransport(winner.transport, other.transport, chosenWs);
        String chosenSpki = !winner.spkiSha256.isEmpty() ? winner.spkiSha256 : other.spkiSha256;
        String chosenHwModel = !winner.hardwareModel.isEmpty() ? winner.hardwareModel : other.hardwareModel;

        return new PeerView(
                chosenDeviceId,
                chosenNick,
                chosenPlatform,
                chosenSlot,
                chosenTransport,
                chosenOnline,
                chosenWs,
                chosenDisc,
                chosenLastSeen,
                chosenCached,
                chosenSelf,
                chosenSpki,
                chosenHwModel
        );
    }

    private static String chooseRicherTransport(String primary, String secondary, boolean wsConnected) {
        String p = primary == null ? "" : primary.trim();
        String s = secondary == null ? "" : secondary.trim();
        if (wsConnected && p.toLowerCase(Locale.ROOT).contains("http") && s.toLowerCase(Locale.ROOT).contains("wss")) {
            return s;
        }
        return !p.isEmpty() ? p : s;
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
        if (candidate.isLiveOnline() && !existing.isLiveOnline()) {
            return true;
        }
        if (!candidate.isLiveOnline() && existing.isLiveOnline()) {
            return false;
        }
        return existing.isSyntheticSlotId() && !candidate.isSyntheticSlotId();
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
