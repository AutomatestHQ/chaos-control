package org.automatest.chaoscontrol;

import java.io.EOFException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/**
 * Pure-JDK-17 Multi-Transport Failover (Relay -> Tunnel -> LAN), CCB1 encrypted beacon decoder,
 * redacted diagnostic banner formatter, and SPKI-pinning SSLSocketFactory builder.
 * ZERO android.*, rikka.*, or org.json.* imports.
 */
final class MultiTransportFailover {
    static final String KIND_RELAY = "relay";
    static final String KIND_TUNNEL = "tunnel";
    static final String KIND_LAN = "lan";

    static final String CCB1_PREFIX = "CCB1.";
    static final int CCB1_MAX_LENGTH = 8192;
    static final long CCB1_MAX_FUTURE_SKEW_MS = 60_000L;

    private static final int CCB1_NONCE_BYTES = 12;
    private static final int CCB1_TAG_BYTES = 16;
    private static final byte[] CCB1_HKDF_SALT =
            "ChaosControl-CCB1-Beacon-v1".getBytes(StandardCharsets.UTF_8);

    private static final Pattern IPV4_RE =
            Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");
    private static final Pattern REDACT_URL_RE =
            Pattern.compile("(?:wss?|https?|chaoscontrol)://\\S+", Pattern.CASE_INSENSITIVE);
    private static final Pattern REDACT_CCB1_RE =
            Pattern.compile("CCB1\\.[A-Za-z0-9_-]+");
    private static final Pattern REDACT_BEARER_RE =
            Pattern.compile("Bearer\\s+\\S+", Pattern.CASE_INSENSITIVE);
    private static final Pattern REDACT_IPV4_RE =
            Pattern.compile("\\b\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d{1,5})?\\b");
    private static final Pattern REDACT_IPV6_RE =
            Pattern.compile(
                    "\\[[0-9a-fA-F:%]{2,}\\](?::\\d{1,5})?"
                            + "|(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?:%[A-Za-z0-9_.-]+)?"
                            + "|(?<![0-9a-fA-F:])(?:fe80::[0-9a-fA-F:%]+|::1)\\b",
                    Pattern.CASE_INSENSITIVE);
    private static final Pattern REDACT_QS_RE =
            Pattern.compile("\\?[^\\s'\"<>]+");
    private static final Pattern REDACT_HEX_RE =
            Pattern.compile("\\b[0-9a-fA-F]{16,}\\b");
    private static final Pattern DEAD_TUNNEL_HTTP_STATUS_RE =
            Pattern.compile("(?:^|[^0-9])(?:530|404)(?:[^0-9]|$)");

    static final class Candidate {
        final String kind;
        final String wsUrl;
        final String httpUrl;
        final String spkiPinSha256;
        final int priority;

        Candidate(String kind, String wsUrl, String httpUrl, String spkiPinSha256, int priority) {
            this.kind = normalizeKind(kind);
            this.wsUrl = wsUrl == null ? "" : wsUrl.trim();
            this.httpUrl = (httpUrl == null || httpUrl.trim().isEmpty())
                    ? deriveHttpUrlFromWs(this.wsUrl)
                    : httpUrl.trim();
            this.spkiPinSha256 = spkiPinSha256 == null ? "" : spkiPinSha256.trim().toLowerCase(Locale.ROOT);
            this.priority = priority;
        }

        String displayLabel() {
            return labelForKind(kind);
        }

        boolean isIpLiteralLan() {
            if (!KIND_LAN.equals(kind)) {
                return false;
            }
            try {
                URI uri = URI.create(wsUrl);
                return isIpLiteralHost(uri.getHost());
            } catch (IllegalArgumentException ignored) {
                return false;
            }
        }
    }

    static final class DecodedBeacon {
        final int version;
        final long tsMs;
        final long ttlMs;
        final long seq;
        final List<Candidate> candidates;

        DecodedBeacon(int version, long tsMs, long ttlMs, List<Candidate> candidates) {
            this(version, tsMs, ttlMs, 0L, candidates);
        }

        DecodedBeacon(int version, long tsMs, long ttlMs, long seq, List<Candidate> candidates) {
            this.version = version;
            this.tsMs = tsMs;
            this.ttlMs = ttlMs;
            this.seq = seq;
            this.candidates = Collections.unmodifiableList(new ArrayList<>(candidates));
        }
    }

    enum CircuitState {
        CLOSED,
        OPEN,
        HALF_OPEN
    }

    /**
     * Thread-safe pure-JDK failover planner enforcing LAN -> Tunnel -> Relay priority,
     * Sticky LKG promotion (dropped after 2 consecutive failures), cellular LAN-skip,
     * and per-transport circuit breakers with escalation ladders.
     */
    static final class FailoverPlanner {
        static final int LAN_FAILURE_THRESHOLD = 2;
        static final long[] LAN_COOLDOWN_LADDER_MS = {60_000L};

        static final int TUNNEL_BEACON_REFRESH_THRESHOLD = 2;
        static final int TUNNEL_DEAD_BEACON_REFRESH_THRESHOLD = 1;
        static final int TUNNEL_FAILURE_THRESHOLD = 3;
        static final long[] TUNNEL_COOLDOWN_LADDER_MS = {30_000L, 60_000L, 120_000L, 300_000L};

        static final int RELAY_FAILURE_THRESHOLD = 2;
        static final long[] RELAY_COOLDOWN_LADDER_MS = {600_000L, 1_800_000L, 3_600_000L};

        static final int LKG_DROP_FAILURE_THRESHOLD = 2;

        static final class StickyLkg {
            final String kind;
            final String wsUrl;
            final long succeededAtMs;

            StickyLkg(String kind, String wsUrl, long succeededAtMs) {
                this.kind = normalizeKind(kind);
                this.wsUrl = wsUrl == null ? "" : wsUrl.trim();
                this.succeededAtMs = succeededAtMs;
            }
        }

        static final class FailureOutcome {
            final boolean shouldRefreshTunnelBeacon;
            final boolean lkgDropped;
            final CircuitState newState;
            final long openUntilMs;

            FailureOutcome(
                    boolean shouldRefreshTunnelBeacon,
                    boolean lkgDropped,
                    CircuitState newState,
                    long openUntilMs
            ) {
                this.shouldRefreshTunnelBeacon = shouldRefreshTunnelBeacon;
                this.lkgDropped = lkgDropped;
                this.newState = newState;
                this.openUntilMs = openUntilMs;
            }
        }

        private static final class CircuitBreaker {
            CircuitState state = CircuitState.CLOSED;
            int consecutiveFailures = 0;
            int openEscalationIndex = 0;
            long openUntilMs = 0L;

            boolean isEligible(long nowMs) {
                if (state == CircuitState.OPEN) {
                    if (nowMs >= openUntilMs) {
                        state = CircuitState.HALF_OPEN;
                        openUntilMs = 0L;
                        return true;
                    }
                    return false;
                }
                return true;
            }

            void recordSuccess() {
                state = CircuitState.CLOSED;
                consecutiveFailures = 0;
                openEscalationIndex = 0;
                openUntilMs = 0L;
            }

            void recordFailure(long nowMs, int threshold, long[] ladderMs) {
                consecutiveFailures++;
                if (state == CircuitState.HALF_OPEN || consecutiveFailures >= threshold) {
                    int idx = Math.min(openEscalationIndex, ladderMs.length - 1);
                    long cooldown = ladderMs[idx];
                    openEscalationIndex = Math.min(openEscalationIndex + 1, ladderMs.length - 1);
                    state = CircuitState.OPEN;
                    openUntilMs = nowMs + cooldown;
                }
            }

            void setHalfOpen() {
                state = CircuitState.HALF_OPEN;
                openUntilMs = 0L;
                consecutiveFailures = 0;
            }

            void resetClosed() {
                state = CircuitState.CLOSED;
                openUntilMs = 0L;
                consecutiveFailures = 0;
                openEscalationIndex = 0;
            }
        }

        private final Object lock = new Object();
        private final Map<String, CircuitBreaker> breakers = new LinkedHashMap<>();
        private StickyLkg lkg = null;
        private int lkgConsecutiveFailures = 0;

        FailoverPlanner() {
            breakers.put(KIND_LAN, new CircuitBreaker());
            breakers.put(KIND_TUNNEL, new CircuitBreaker());
            breakers.put(KIND_RELAY, new CircuitBreaker());
        }

        private CircuitBreaker breakerFor(String kind) {
            String norm = normalizeKind(kind);
            CircuitBreaker cb = breakers.get(norm);
            if (cb == null) {
                cb = new CircuitBreaker();
                breakers.put(norm, cb);
            }
            return cb;
        }

        void setStickyLkg(String kind, String wsUrl, long succeededAtMs) {
            if (kind == null || kind.trim().isEmpty() || !isValidTransportWsUrl(wsUrl)) {
                return;
            }
            synchronized (lock) {
                this.lkg = new StickyLkg(kind, wsUrl, succeededAtMs);
                this.lkgConsecutiveFailures = 0;
            }
        }

        StickyLkg stickyLkg() {
            synchronized (lock) {
                return lkg;
            }
        }

        void clearStickyLkg() {
            synchronized (lock) {
                lkg = null;
                lkgConsecutiveFailures = 0;
            }
        }

        CircuitState circuitState(String kind) {
            synchronized (lock) {
                return breakerFor(kind).state;
            }
        }

        CircuitState circuitState(String kind, long nowMs) {
            synchronized (lock) {
                CircuitBreaker cb = breakerFor(kind);
                cb.isEligible(nowMs);
                return cb.state;
            }
        }

        long circuitOpenUntilMs(String kind) {
            synchronized (lock) {
                return breakerFor(kind).openUntilMs;
            }
        }

        int consecutiveFailures(String kind) {
            synchronized (lock) {
                return breakerFor(kind).consecutiveFailures;
            }
        }

        void resetLanCircuit() {
            synchronized (lock) {
                breakerFor(KIND_LAN).resetClosed();
            }
        }

        void markTunnelBeaconRefreshed(long nowMs) {
            synchronized (lock) {
                breakerFor(KIND_TUNNEL).setHalfOpen();
            }
        }

        void resetForManualRetry() {
            synchronized (lock) {
                for (CircuitBreaker cb : breakers.values()) {
                    if (cb.state != CircuitState.CLOSED || cb.consecutiveFailures > 0 || cb.openUntilMs > 0L) {
                        cb.setHalfOpen();
                    }
                }
            }
        }

        void recordSuccess(Candidate candidate, long nowMs) {
            if (candidate == null) {
                return;
            }
            synchronized (lock) {
                breakerFor(candidate.kind).recordSuccess();
                lkg = new StickyLkg(candidate.kind, candidate.wsUrl, nowMs);
                lkgConsecutiveFailures = 0;
            }
        }

        FailureOutcome recordFailure(Candidate candidate, long nowMs) {
            return recordFailure(candidate, nowMs, null);
        }

        FailureOutcome recordFailure(Candidate candidate, long nowMs, Throwable error) {
            boolean deadTunnel = candidate != null
                    && KIND_TUNNEL.equals(candidate.kind)
                    && isDeadTunnelFailure(error);
            return recordFailureInternal(candidate, nowMs, deadTunnel);
        }

        FailureOutcome recordCleanClose(Candidate candidate, long nowMs) {
            return recordCleanClose(candidate, nowMs, true);
        }

        FailureOutcome recordCleanClose(Candidate candidate, long nowMs, boolean wasAuthenticated) {
            if (candidate == null) {
                return new FailureOutcome(false, false, CircuitState.CLOSED, 0L);
            }
            if (wasAuthenticated) {
                synchronized (lock) {
                    CircuitBreaker cb = breakerFor(candidate.kind);
                    boolean refreshBeacon = KIND_TUNNEL.equals(candidate.kind);
                    return new FailureOutcome(refreshBeacon, false, cb.state, cb.openUntilMs);
                }
            }
            boolean refreshTunnel = KIND_TUNNEL.equals(candidate.kind);
            return recordFailureInternal(candidate, nowMs, refreshTunnel);
        }

        private FailureOutcome recordFailureInternal(
                Candidate candidate,
                long nowMs,
                boolean immediateTunnelRefresh
        ) {
            if (candidate == null) {
                return new FailureOutcome(false, false, CircuitState.CLOSED, 0L);
            }
            synchronized (lock) {
                boolean lkgDropped = false;
                if (lkg != null
                        && lkg.kind.equals(candidate.kind)
                        && lkg.wsUrl.equals(candidate.wsUrl)) {
                    lkgConsecutiveFailures++;
                    if (lkgConsecutiveFailures >= LKG_DROP_FAILURE_THRESHOLD) {
                        lkg = null;
                        lkgConsecutiveFailures = 0;
                        lkgDropped = true;
                    }
                }

                CircuitBreaker cb = breakerFor(candidate.kind);
                int threshold;
                long[] ladder;
                if (KIND_LAN.equals(candidate.kind)) {
                    threshold = LAN_FAILURE_THRESHOLD;
                    ladder = LAN_COOLDOWN_LADDER_MS;
                } else if (KIND_TUNNEL.equals(candidate.kind)) {
                    threshold = TUNNEL_FAILURE_THRESHOLD;
                    ladder = TUNNEL_COOLDOWN_LADDER_MS;
                } else {
                    threshold = RELAY_FAILURE_THRESHOLD;
                    ladder = RELAY_COOLDOWN_LADDER_MS;
                }
                cb.recordFailure(nowMs, threshold, ladder);
                int refreshThreshold = immediateTunnelRefresh
                        ? TUNNEL_DEAD_BEACON_REFRESH_THRESHOLD
                        : TUNNEL_BEACON_REFRESH_THRESHOLD;
                boolean refreshBeacon = KIND_TUNNEL.equals(candidate.kind)
                        && cb.consecutiveFailures >= refreshThreshold;
                return new FailureOutcome(refreshBeacon, lkgDropped, cb.state, cb.openUntilMs);
            }
        }

        List<Candidate> planCandidates(
                List<Candidate> allCandidates,
                boolean isWifiOrEthernet,
                boolean isCellularOnly,
                long nowMs
        ) {
            if (allCandidates == null || allCandidates.isEmpty()) {
                return Collections.emptyList();
            }
            boolean lanAllowed = isWifiOrEthernet && !isCellularOnly;
            synchronized (lock) {
                List<Candidate> eligible = new ArrayList<>(allCandidates.size());
                for (Candidate c : allCandidates) {
                    if (c == null) {
                        continue;
                    }
                    if (KIND_LAN.equals(c.kind) && !lanAllowed) {
                        continue;
                    }
                    if (!breakerFor(c.kind).isEligible(nowMs)) {
                        continue;
                    }
                    eligible.add(c);
                }
                eligible.sort(Comparator.comparingInt((Candidate c) -> kindRank(c.kind))
                        .thenComparingInt(c -> c.priority));

                if (lkg != null && !(isCellularOnly && KIND_LAN.equals(lkg.kind))) {
                    int lkgIdx = -1;
                    for (int i = 0; i < eligible.size(); i++) {
                        Candidate c = eligible.get(i);
                        if (lkg.kind.equals(c.kind) && lkg.wsUrl.equals(c.wsUrl)) {
                            lkgIdx = i;
                            break;
                        }
                    }
                    if (lkgIdx > 0) {
                        Candidate promoted = eligible.remove(lkgIdx);
                        eligible.add(0, promoted);
                    }
                }
                return Collections.unmodifiableList(eligible);
            }
        }

        long nextEligibleDelayMs(
                List<Candidate> allCandidates,
                boolean isWifiOrEthernet,
                boolean isCellularOnly,
                long nowMs
        ) {
            if (allCandidates == null || allCandidates.isEmpty()) {
                return -1L;
            }
            boolean lanAllowed = isWifiOrEthernet && !isCellularOnly;
            synchronized (lock) {
                long shortestWait = Long.MAX_VALUE;
                for (Candidate c : allCandidates) {
                    if (c == null) {
                        continue;
                    }
                    if (KIND_LAN.equals(c.kind) && !lanAllowed) {
                        continue;
                    }
                    CircuitBreaker cb = breakerFor(c.kind);
                    if (cb.isEligible(nowMs)) {
                        return 0L;
                    }
                    long wait = Math.max(1L, cb.openUntilMs - nowMs);
                    if (wait < shortestWait) {
                        shortestWait = wait;
                    }
                }
                return shortestWait == Long.MAX_VALUE ? -1L : shortestWait;
            }
        }

        String diagnosticsSummary(long nowMs) {
            synchronized (lock) {
                StringBuilder sb = new StringBuilder();
                String[] kinds = {KIND_LAN, KIND_TUNNEL, KIND_RELAY};
                for (int i = 0; i < kinds.length; i++) {
                    if (i > 0) {
                        sb.append(' ');
                    }
                    String k = kinds[i];
                    CircuitBreaker cb = breakerFor(k);
                    cb.isEligible(nowMs);
                    sb.append(labelForKind(k)).append(':');
                    if (cb.state == CircuitState.OPEN) {
                        long remSec = Math.max(1L, (cb.openUntilMs - nowMs + 999L) / 1_000L);
                        sb.append("open(").append(remSec).append("s)");
                    } else if (cb.state == CircuitState.HALF_OPEN) {
                        sb.append("half-open");
                    } else {
                        sb.append("closed");
                    }
                }
                if (lkg != null) {
                    sb.append(" \u00b7 LKG:").append(labelForKind(lkg.kind));
                }
                return sb.toString();
            }
        }
    }

    private MultiTransportFailover() {}

    static String normalizeKind(String kind) {
        if (kind == null) {
            throw new SecurityException("CCB1_MALFORMED: missing transport kind");
        }
        String k = kind.trim().toLowerCase(Locale.ROOT);
        if (KIND_RELAY.equals(k) || KIND_TUNNEL.equals(k) || KIND_LAN.equals(k)) {
            return k;
        }
        throw new SecurityException("CCB1_MALFORMED: unsupported transport kind");
    }

    static int kindRank(String kind) {
        String norm = normalizeKind(kind);
        if (KIND_LAN.equals(norm)) return 0;
        if (KIND_TUNNEL.equals(norm)) return 1;
        if (KIND_RELAY.equals(norm)) return 2;
        return 3;
    }

    static String labelForKind(String kind) {
        if (kind == null) {
            return "Relay";
        }
        String k = kind.trim().toLowerCase(Locale.ROOT);
        if (KIND_LAN.equals(k)) return "LAN";
        if (KIND_TUNNEL.equals(k)) return "Tunnel";
        return "Relay";
    }

    static boolean isIpLiteralHost(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String clean = (host.startsWith("[") && host.endsWith("]") && host.length() > 2)
                ? host.substring(1, host.length() - 1)
                : host;
        if (IPV4_RE.matcher(clean).matches()) {
            return true;
        }
        return clean.indexOf(':') >= 0;
    }

    static boolean isValidTransportWsUrl(String wsUrl) {
        String url = wsUrl == null ? "" : wsUrl.trim();
        if (url.isEmpty()) {
            return false;
        }
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost();
            int port = uri.getPort();
            if (host == null || host.isEmpty()
                    || uri.getRawUserInfo() != null
                    || uri.getRawFragment() != null
                    || (port != -1 && (port < 1 || port > 65535))) {
                return false;
            }
            if ("wss".equals(scheme)) {
                return true;
            }
            String socketHost = (host.startsWith("[") && host.endsWith("]") && host.length() > 2)
                    ? host.substring(1, host.length() - 1)
                    : host;
            return "ws".equals(scheme)
                    && ("127.0.0.1".equals(socketHost)
                        || "localhost".equalsIgnoreCase(socketHost)
                        || "::1".equals(socketHost));
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    static boolean isValidTransportHttpUrl(String httpUrl) {
        String url = httpUrl == null ? "" : httpUrl.trim();
        if (url.isEmpty()) {
            return false;
        }
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost();
            int port = uri.getPort();
            if (host == null || host.isEmpty()
                    || uri.getRawUserInfo() != null
                    || uri.getRawFragment() != null
                    || uri.getRawQuery() != null
                    || (port != -1 && (port < 1 || port > 65535))) {
                return false;
            }
            if ("https".equals(scheme)) {
                return true;
            }
            String socketHost = (host.startsWith("[") && host.endsWith("]") && host.length() > 2)
                    ? host.substring(1, host.length() - 1)
                    : host;
            return "http".equals(scheme)
                    && ("127.0.0.1".equals(socketHost)
                        || "localhost".equalsIgnoreCase(socketHost)
                        || "::1".equals(socketHost));
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    static String deriveHttpUrlFromWs(String wsUrl) {
        if (!isValidTransportWsUrl(wsUrl)) {
            return "";
        }
        try {
            URI uri = URI.create(wsUrl.trim());
            String scheme = "wss".equalsIgnoreCase(uri.getScheme()) ? "https" : "http";
            int port = uri.getPort();
            String authority = uri.getHost();
            if (port != -1) {
                boolean def = ("https".equals(scheme) && port == 443)
                        || ("http".equals(scheme) && port == 80);
                if (!def) {
                    authority = authority + ":" + port;
                }
            }
            String rawPath = uri.getRawPath();
            String basePath = "";
            if (rawPath != null && !rawPath.isEmpty()) {
                String trimmedPath = rawPath.replaceAll("/+$", "");
                if (trimmedPath.endsWith("/ws")) {
                    trimmedPath = trimmedPath.substring(0, trimmedPath.length() - 3);
                }
                basePath = trimmedPath;
            }
            return scheme + "://" + authority + basePath;
        } catch (IllegalArgumentException ignored) {
            return "";
        }
    }

    static boolean isLowerHex64(String s) {
        if (s == null || s.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    static DecodedBeacon decodeCcb1Beacon(
            String token,
            byte[] e2eeMasterKey32,
            String ownerHash,
            long nowMs
    ) {
        if (token == null) {
            throw new SecurityException("CCB1_MALFORMED: null beacon token");
        }
        String trimmed = token.trim();
        if (!trimmed.startsWith(CCB1_PREFIX)) {
            throw new SecurityException("CCB1_MALFORMED: missing CCB1. prefix");
        }
        if (trimmed.length() > CCB1_MAX_LENGTH) {
            throw new SecurityException("CCB1_MALFORMED: beacon exceeds max length");
        }
        if (e2eeMasterKey32 == null || e2eeMasterKey32.length != 32) {
            throw new SecurityException("CCB1_KEY_INVALID: 32-byte E2EE master key required");
        }
        String ownerLower = ownerHash == null ? "" : ownerHash.trim().toLowerCase(Locale.ROOT);
        if (ownerLower.isEmpty()) {
            throw new SecurityException("CCB1_OWNER_INVALID: ownerHash required");
        }
        String b64 = trimmed.substring(CCB1_PREFIX.length());
        if (b64.isEmpty() || b64.indexOf('=') >= 0 || b64.indexOf('+') >= 0 || b64.indexOf('/') >= 0) {
            throw new SecurityException("CCB1_MALFORMED: invalid unpadded base64url payload");
        }
        final byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(b64);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("CCB1_MALFORMED: invalid base64url encoding", e);
        }
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(b64)) {
            throw new SecurityException("CCB1_MALFORMED: non-canonical base64url encoding");
        }
        if (raw.length < CCB1_NONCE_BYTES + CCB1_TAG_BYTES) {
            throw new SecurityException("CCB1_MALFORMED: truncated payload");
        }
        byte[] nonce = Arrays.copyOfRange(raw, 0, CCB1_NONCE_BYTES);
        byte[] ctAndTag = Arrays.copyOfRange(raw, CCB1_NONCE_BYTES, raw.length);

        byte[] prk = null;
        byte[] aesKey = null;
        final byte[] plain;
        try {
            prk = hmacSha256(CCB1_HKDF_SALT, e2eeMasterKey32);
            byte[] info = ("CCB1|key|" + ownerLower).getBytes(StandardCharsets.UTF_8);
            byte[] infoPlusOne = Arrays.copyOf(info, info.length + 1);
            infoPlusOne[info.length] = (byte) 0x01;
            aesKey = hmacSha256(prk, infoPlusOne);
            byte[] aad = ("CCB1|" + ownerLower).getBytes(StandardCharsets.UTF_8);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(128, nonce));
            cipher.updateAAD(aad);
            plain = cipher.doFinal(ctAndTag);
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("CCB1_AUTH_FAILED: beacon decryption failed", e);
        } finally {
            if (prk != null) Arrays.fill(prk, (byte) 0);
            if (aesKey != null) Arrays.fill(aesKey, (byte) 0);
        }

        final Map<String, Object> obj;
        try {
            Object parsed = MiniJsonParser.parse(new String(plain, StandardCharsets.UTF_8));
            if (!(parsed instanceof Map)) {
                throw new SecurityException("CCB1_MALFORMED: beacon JSON must be an object");
            }
            obj = (Map<String, Object>) parsed;
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("CCB1_MALFORMED: invalid beacon JSON", e);
        }

        long version = asLong(obj.get("v"), -1L);
        long tsMs = asLong(obj.get("ts_ms"), -1L);
        long ttlMs = asLong(obj.get("ttl_ms"), -1L);
        if (version != 1L) {
            throw new SecurityException("CCB1_VERSION_UNSUPPORTED: expected v==1");
        }
        if (tsMs <= 0L || ttlMs < 1_000L || ttlMs > 86_400_000L) {
            throw new SecurityException("CCB1_MALFORMED: invalid ts_ms or ttl_ms");
        }
        if ((nowMs - tsMs) > ttlMs) {
            throw new SecurityException("CCB1_EXPIRED: beacon TTL exceeded");
        }
        if ((tsMs - nowMs) > CCB1_MAX_FUTURE_SKEW_MS) {
            throw new SecurityException("CCB1_CLOCK_SKEW: beacon ts_ms too far in future");
        }
        Object rawNick = obj.get("device_nickname");
        if (rawNick != null) {
            if (!(rawNick instanceof String) || ((String) rawNick).length() > 128) {
                throw new SecurityException("CCB1_MALFORMED: invalid device_nickname");
            }
        }
        long seq = 0L;
        if (obj.containsKey("seq") && obj.get("seq") != null) {
            long parsedSeq = asStrictLong(obj.get("seq"), Long.MIN_VALUE);
            if (parsedSeq < 0L) {
                throw new SecurityException("CCB1_MALFORMED: seq must be a non-negative integer");
            }
            seq = parsedSeq;
        }

        Object rawTransports = obj.get("transports");
        if (!(rawTransports instanceof List) || ((List<?>) rawTransports).isEmpty()) {
            throw new SecurityException("CCB1_MALFORMED: missing or empty transports array");
        }
        List<Candidate> out = new ArrayList<>();
        List<?> tList = (List<?>) rawTransports;
        int defaultPriority = 10;
        for (Object item : tList) {
            if (!(item instanceof Map)) {
                throw new SecurityException("CCB1_MALFORMED: transport entry must be an object");
            }
            Map<String, Object> entry = (Map<String, Object>) item;
            Object rawKind = entry.get("kind");
            if (!(rawKind instanceof String)) {
                throw new SecurityException("CCB1_MALFORMED: transport kind must be a string");
            }
            String kind = normalizeKind((String) rawKind);
            Object rawWsUrl = entry.get("ws_url");
            if (!(rawWsUrl instanceof String)) {
                throw new SecurityException("CCB1_UNSAFE_URL: ws_url must be a string");
            }
            String wsUrl = ((String) rawWsUrl).trim();
            Object rawHttpUrl = entry.get("http_url");
            if (rawHttpUrl != null && !(rawHttpUrl instanceof String)) {
                throw new SecurityException("CCB1_UNSAFE_URL: http_url must be a string");
            }
            String httpUrl = rawHttpUrl == null ? "" : ((String) rawHttpUrl).trim();
            Object rawPinObj = entry.containsKey("spki_pin_sha256")
                    ? entry.get("spki_pin_sha256")
                    : entry.get("spki_sha256");
            if (rawPinObj != null && !(rawPinObj instanceof String)) {
                throw new SecurityException("CCB1_MALFORMED: spki_pin_sha256 must be a string");
            }
            String pin = rawPinObj == null ? "" : ((String) rawPinObj).trim().toLowerCase(Locale.ROOT);
            Object rawPrio = entry.get("priority");
            int priority;
            if (rawPrio == null) {
                priority = defaultPriority++;
            } else {
                long parsedPrio = asStrictLong(rawPrio, Long.MIN_VALUE);
                if (parsedPrio == Long.MIN_VALUE || parsedPrio < 0L || parsedPrio > 1000L) {
                    throw new SecurityException("CCB1_MALFORMED: priority must be integer in [0, 1000]");
                }
                priority = (int) parsedPrio;
            }

            if (!isValidTransportWsUrl(wsUrl)) {
                throw new SecurityException("CCB1_UNSAFE_URL: invalid or insecure ws_url");
            }
            if (!httpUrl.isEmpty() && !isValidTransportHttpUrl(httpUrl)) {
                throw new SecurityException("CCB1_UNSAFE_URL: invalid or insecure http_url");
            }
            if (!pin.isEmpty() && !isLowerHex64(pin)) {
                throw new SecurityException("CCB1_MALFORMED: invalid spki_pin_sha256");
            }
            out.add(new Candidate(kind, wsUrl, httpUrl, pin, priority));
        }
        out.sort(Comparator.comparingInt((Candidate c) -> kindRank(c.kind))
                .thenComparingInt(c -> c.priority));
        return new DecodedBeacon((int) version, tsMs, ttlMs, seq, out);
    }

    static List<Candidate> buildCandidates(
            String relayWsUrl,
            String tunnelWsUrl,
            String lanWsUrl,
            String ccb1Beacon,
            byte[] e2eeMasterKey32,
            String ownerHash,
            long nowMs
    ) {
        List<Candidate> collected = new ArrayList<>();
        if (isValidTransportWsUrl(relayWsUrl)) {
            collected.add(new Candidate(KIND_RELAY, relayWsUrl, "", "", 0));
        }
        if (isValidTransportWsUrl(tunnelWsUrl)) {
            collected.add(new Candidate(KIND_TUNNEL, tunnelWsUrl, "", "", 0));
        }
        if (isValidTransportWsUrl(lanWsUrl)) {
            collected.add(new Candidate(KIND_LAN, lanWsUrl, "", "", 0));
        }
        if (ccb1Beacon != null && !ccb1Beacon.trim().isEmpty()) {
            try {
                DecodedBeacon beacon = decodeCcb1Beacon(ccb1Beacon, e2eeMasterKey32, ownerHash, nowMs);
                collected.addAll(beacon.candidates);
            } catch (SecurityException ignored) {
                // Expired or invalid beacons must not block static configured transports.
            }
        }
        collected.sort(Comparator.comparingInt((Candidate c) -> kindRank(c.kind))
                .thenComparingInt(c -> c.priority));
        Map<String, Candidate> dedupByUrl = new LinkedHashMap<>();
        for (Candidate c : collected) {
            Candidate existing = dedupByUrl.get(c.wsUrl);
            if (existing == null) {
                dedupByUrl.put(c.wsUrl, c);
            } else {
                // Preserve non-empty SPKI pin and HTTP URL if beacon provides stronger pin for same wsUrl.
                String mergedPin = !existing.spkiPinSha256.isEmpty() ? existing.spkiPinSha256 : c.spkiPinSha256;
                String mergedHttp = !existing.httpUrl.isEmpty() ? existing.httpUrl : c.httpUrl;
                int mergedPriority = Math.min(existing.priority, c.priority);
                if (!mergedPin.equals(existing.spkiPinSha256)
                        || !mergedHttp.equals(existing.httpUrl)
                        || mergedPriority != existing.priority) {
                    dedupByUrl.put(c.wsUrl, new Candidate(existing.kind, existing.wsUrl, mergedHttp, mergedPin, mergedPriority));
                }
            }
        }
        return new ArrayList<>(dedupByUrl.values());
    }

    static Candidate selectNext(List<Candidate> candidates, int attemptIndex) {
        if (candidates == null || candidates.isEmpty()) {
            return null;
        }
        return candidates.get(Math.floorMod(attemptIndex, candidates.size()));
    }

    static boolean isDeadTunnelFailure(Throwable t) {
        Throwable cur = t;
        for (int depth = 0; cur != null && depth < 8; depth++) {
            if (cur instanceof UnknownHostException
                    || cur instanceof ConnectException
                    || cur instanceof SocketTimeoutException) {
                return true;
            }
            String msg = cur.getMessage();
            if (msg != null && DEAD_TUNNEL_HTTP_STATUS_RE.matcher(msg).find()) {
                return true;
            }
            Throwable next = cur.getCause();
            if (next == cur) {
                break;
            }
            cur = next;
        }
        return false;
    }

    static String classifyThrowable(Throwable t) {
        Throwable cur = t;
        for (int depth = 0; cur != null && depth < 8; depth++) {
            if (cur instanceof SocketTimeoutException) {
                return "TCP timeout";
            }
            if (cur instanceof ConnectException) {
                return "connection refused";
            }
            if (cur instanceof UnknownHostException) {
                return "DNS error";
            }
            if (cur instanceof SSLException || cur instanceof CertificateException) {
                return "TLS error";
            }
            if (cur instanceof EOFException) {
                return "socket closed";
            }
            if (cur instanceof SecurityException) {
                return "TLS/auth error";
            }
            String msg = cur.getMessage();
            if (msg != null) {
                String low = msg.toLowerCase(Locale.ROOT);
                if (low.contains("timed out") || low.contains("timeout")) {
                    return "TCP timeout";
                }
                if (low.contains("upgrade rejected") || low.contains(" 401 ") || low.contains(" 403 ")) {
                    return "upgrade rejected";
                }
                if (low.contains("connection reset")) {
                    return "connection reset";
                }
                if (low.contains("refused")) {
                    return "connection refused";
                }
                if (low.contains("ssl") || low.contains("tls") || low.contains("certificate") || low.contains("spki")) {
                    return "TLS error";
                }
            }
            Throwable next = cur.getCause();
            if (next == cur) {
                break;
            }
            cur = next;
        }
        return "network error";
    }

    static String redactSensitive(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String s = REDACT_URL_RE.matcher(input).replaceAll("[redacted-url]");
        s = REDACT_CCB1_RE.matcher(s).replaceAll("[redacted-beacon]");
        s = REDACT_BEARER_RE.matcher(s).replaceAll("Bearer [redacted]");
        s = REDACT_QS_RE.matcher(s).replaceAll("");
        s = REDACT_IPV6_RE.matcher(s).replaceAll("[redacted-ip]");
        s = REDACT_IPV4_RE.matcher(s).replaceAll("[redacted-ip]");
        s = REDACT_HEX_RE.matcher(s).replaceAll("[redacted-hex]");
        return s.trim();
    }

    static String formatBanner(
            String state,
            String activeTransport,
            String failedTransport,
            String errorKind,
            String nextTransport
    ) {
        String st = state == null ? "" : state.trim().toUpperCase(Locale.ROOT);
        if ("CONNECTED".equals(st)) {
            return "Connected \u00b7 " + labelForKind(activeTransport);
        }
        String safeErr = redactSensitive(errorKind);
        if (safeErr.isEmpty()) {
            safeErr = "network error";
        }
        boolean hasFailed = failedTransport != null && !failedTransport.trim().isEmpty();
        boolean hasNext = nextTransport != null && !nextTransport.trim().isEmpty();
        if (hasFailed && hasNext) {
            return labelForKind(failedTransport) + " " + safeErr + " \u00b7 trying " + labelForKind(nextTransport);
        }
        if (hasFailed) {
            return "Offline \u00b7 " + labelForKind(failedTransport) + " " + safeErr;
        }
        if ("CONNECTING".equals(st)) {
            return "Connecting \u00b7 " + labelForKind(activeTransport);
        }
        if ("DISCONNECTED".equals(st)) {
            return "Offline";
        }
        return redactSensitive(st.isEmpty() ? "Offline" : st);
    }

    static SSLSocketFactory buildPinnedSslSocketFactory(
            String expectedSpkiPinHex,
            boolean requireSealedRelayPin
    ) throws Exception {
        final String cleanPin = expectedSpkiPinHex == null
                ? ""
                : expectedSpkiPinHex.trim().toLowerCase(Locale.ROOT);
        if (!cleanPin.isEmpty() && !isLowerHex64(cleanPin)) {
            throw new SecurityException("SPKI_PIN_INVALID: expected 64-char lowercase hex SHA-256");
        }
        final X509TrustManager defaultTm = loadDefaultX509TrustManager();
        final X509TrustManager androidCaTm = tryLoadAndroidCaStoreTrustManager();
        final byte[] expectedPinBytes = cleanPin.isEmpty()
                ? null
                : cleanPin.getBytes(StandardCharsets.US_ASCII);

        X509TrustManager pinningTm = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                if (defaultTm != null) {
                    defaultTm.checkClientTrusted(chain, authType);
                    return;
                }
                throw new CertificateException("No default X509TrustManager available");
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                if (chain == null || chain.length == 0 || chain[0] == null) {
                    throw new CertificateException("Empty server certificate chain");
                }
                CertificateException chainError = null;
                boolean caTrusted = false;
                if (defaultTm != null) {
                    try {
                        defaultTm.checkServerTrusted(chain, authType);
                        caTrusted = true;
                    } catch (CertificateException ce) {
                        chainError = ce;
                    }
                }
                if (!caTrusted && androidCaTm != null) {
                    try {
                        androidCaTm.checkServerTrusted(chain, authType);
                        caTrusted = true;
                        chainError = null;
                    } catch (CertificateException ce) {
                        chainError = ce;
                    }
                }

                byte[] leafSpki = chain[0].getPublicKey().getEncoded();
                if (expectedPinBytes != null) {
                    // Enforce leaf certificate validity window even on explicitly pinned LAN/tunnel certs.
                    chain[0].checkValidity();
                    byte[] actualHex = computeSha256Hex(leafSpki).getBytes(StandardCharsets.US_ASCII);
                    if (!MessageDigest.isEqual(actualHex, expectedPinBytes)) {
                        throw new CertificateException("SPKI_PIN_MISMATCH: leaf certificate pin rejected");
                    }
                    // Explicit 64-hex pin matches in constant time (supports pinned LAN certs and tunnels).
                    return;
                }
                if (!caTrusted) {
                    throw chainError != null
                            ? chainError
                            : new CertificateException("Server certificate chain untrusted");
                }
                if (requireSealedRelayPin && !SealedConfig.isRelaySpkiAllowed(leafSpki)) {
                    throw new CertificateException("RELAY_SPKI_PIN_MISMATCH: sealed relay pin rejected");
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return defaultTm != null ? defaultTm.getAcceptedIssuers() : new X509Certificate[0];
            }
        };

        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{pinningTm}, null);
        return ctx.getSocketFactory();
    }

    private static X509TrustManager loadDefaultX509TrustManager() {
        try {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager) {
                    return (X509TrustManager) tm;
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static X509TrustManager tryLoadAndroidCaStoreTrustManager() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidCAStore");
            ks.load(null);
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(
                    TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager) {
                    return (X509TrustManager) tm;
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static byte[] hmacSha256(byte[] key, byte[] msg) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(msg);
    }

    private static String computeSha256Hex(byte[] data) throws CertificateException {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            return SealedConfig.toLowerHex(digest);
        } catch (Exception e) {
            throw new CertificateException("SHA-256 unavailable", e);
        }
    }

    private static String asString(Object v, String def) {
        return v instanceof String ? ((String) v).trim() : def;
    }

    private static long asLong(Object v, long def) {
        return asStrictLong(v, def);
    }

    private static long asStrictLong(Object v, long def) {
        if (v instanceof Long || v instanceof Integer || v instanceof Short || v instanceof Byte) {
            return ((Number) v).longValue();
        }
        return def;
    }

    /**
     * Minimal strict pure-JDK JSON parser used by CCB1 beacon decoding (zero org.json dependency).
     */
    static final class MiniJsonParser {
        private final String s;
        private int i = 0;

        private MiniJsonParser(String s) {
            this.s = s;
        }

        static Object parse(String raw) {
            if (raw == null) {
                throw new IllegalArgumentException("null JSON");
            }
            MiniJsonParser p = new MiniJsonParser(raw);
            Object val = p.parseValue();
            p.skipWs();
            if (p.i != p.s.length()) {
                throw new IllegalArgumentException("trailing JSON content");
            }
            return val;
        }

        private void skipWs() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') i++;
                else break;
            }
        }

        private Object parseValue() {
            skipWs();
            if (i >= s.length()) throw new IllegalArgumentException("unexpected EOF");
            char c = s.charAt(i);
            if (c == '{') return parseObject();
            if (c == '[') return parseArray();
            if (c == '"') return parseString();
            if (c == 't') return parseLiteral("true", Boolean.TRUE);
            if (c == 'f') return parseLiteral("false", Boolean.FALSE);
            if (c == 'n') return parseLiteral("null", null);
            if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
            throw new IllegalArgumentException("unexpected char: " + c);
        }

        private Object parseLiteral(String lit, Object val) {
            if (!s.startsWith(lit, i)) throw new IllegalArgumentException("expected " + lit);
            i += lit.length();
            return val;
        }

        private Map<String, Object> parseObject() {
            i++; // '{'
            Map<String, Object> out = new LinkedHashMap<>();
            skipWs();
            if (i < s.length() && s.charAt(i) == '}') {
                i++;
                return out;
            }
            while (true) {
                skipWs();
                if (i >= s.length() || s.charAt(i) != '"') {
                    throw new IllegalArgumentException("expected string key");
                }
                String key = parseString();
                skipWs();
                if (i >= s.length() || s.charAt(i) != ':') {
                    throw new IllegalArgumentException("expected ':'");
                }
                i++;
                Object val = parseValue();
                out.put(key, val);
                skipWs();
                if (i >= s.length()) throw new IllegalArgumentException("unterminated object");
                char next = s.charAt(i++);
                if (next == '}') return out;
                if (next != ',') throw new IllegalArgumentException("expected ',' or '}'");
            }
        }

        private List<Object> parseArray() {
            i++; // '['
            List<Object> out = new ArrayList<>();
            skipWs();
            if (i < s.length() && s.charAt(i) == ']') {
                i++;
                return out;
            }
            while (true) {
                out.add(parseValue());
                skipWs();
                if (i >= s.length()) throw new IllegalArgumentException("unterminated array");
                char next = s.charAt(i++);
                if (next == ']') return out;
                if (next != ',') throw new IllegalArgumentException("expected ',' or ']'");
            }
        }

        private String parseString() {
            i++; // '"'
            StringBuilder sb = new StringBuilder();
            while (i < s.length()) {
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (i >= s.length()) throw new IllegalArgumentException("unterminated escape");
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (i + 4 > s.length()) throw new IllegalArgumentException("bad unicode escape");
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                            break;
                        default:
                            throw new IllegalArgumentException("invalid escape: \\" + e);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("unterminated string");
        }

        private Number parseNumber() {
            int start = i;
            if (s.charAt(i) == '-') i++;
            while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') i++;
            boolean isFloat = false;
            if (i < s.length() && s.charAt(i) == '.') {
                isFloat = true;
                i++;
                while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') i++;
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                isFloat = true;
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
                while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') i++;
            }
            String num = s.substring(start, i);
            if (isFloat) {
                return Double.valueOf(num);
            }
            return Long.valueOf(num);
        }
    }
}
