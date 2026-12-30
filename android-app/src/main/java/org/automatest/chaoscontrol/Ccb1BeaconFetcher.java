package org.automatest.chaoscontrol;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-JDK-17 encrypted CCB1 beacon auto-discovery client for ntfy.sh (or loopback mock server).
 * Enforces deterministic HMAC-SHA256 topic derivation, single-flight rate limiting, fail-closed
 * TLS/AES-256-GCM verification, and monotonic (seq, tsMs) anti-replay.
 * ZERO android.*, rikka.*, or org.json.* imports.
 */
final class Ccb1BeaconFetcher {
    static final String DEFAULT_NTFY_BASE_URL = "https://ntfy.sh";
    static final long MIN_FETCH_INTERVAL_MS = 30_000L;
    static final int CONNECT_TIMEOUT_MS = 4_000;
    static final int READ_TIMEOUT_MS = 5_000;
    static final int MAX_BODY_BYTES = 65_536;
    private static final String TOPIC_PREFIX = "cc-";
    private static final String TOPIC_DOMAIN = "CCB1|ntfy-topic|";

    enum Status {
        UPDATED,
        UNCHANGED,
        RATE_LIMITED,
        IN_FLIGHT,
        NO_BEACON,
        FAILED
    }

    static final class FetchResult {
        final Status status;
        final String beaconToken;
        final MultiTransportFailover.DecodedBeacon decodedBeacon;
        final String tunnelWsUrl;
        final String lanWsUrl;
        final long seq;
        final long tsMs;
        final String errorKind;

        private FetchResult(
                Status status,
                String beaconToken,
                MultiTransportFailover.DecodedBeacon decodedBeacon,
                String tunnelWsUrl,
                String lanWsUrl,
                long seq,
                long tsMs,
                String errorKind
        ) {
            this.status = status;
            this.beaconToken = beaconToken == null ? "" : beaconToken;
            this.decodedBeacon = decodedBeacon;
            this.tunnelWsUrl = tunnelWsUrl == null ? "" : tunnelWsUrl;
            this.lanWsUrl = lanWsUrl == null ? "" : lanWsUrl;
            this.seq = seq;
            this.tsMs = tsMs;
            this.errorKind = errorKind == null ? "" : errorKind;
        }

        static FetchResult updated(
                String token,
                MultiTransportFailover.DecodedBeacon decoded,
                String tunnelWsUrl,
                String lanWsUrl
        ) {
            return new FetchResult(
                    Status.UPDATED, token, decoded, tunnelWsUrl, lanWsUrl, decoded.seq, decoded.tsMs, "");
        }

        static FetchResult unchanged(long seq, long tsMs) {
            return new FetchResult(Status.UNCHANGED, "", null, "", "", seq, tsMs, "");
        }

        static FetchResult rateLimited() {
            return new FetchResult(Status.RATE_LIMITED, "", null, "", "", 0L, 0L, "");
        }

        static FetchResult inFlight() {
            return new FetchResult(Status.IN_FLIGHT, "", null, "", "", 0L, 0L, "");
        }

        static FetchResult noBeacon() {
            return new FetchResult(Status.NO_BEACON, "", null, "", "", 0L, 0L, "");
        }

        static FetchResult failed(String errorKind) {
            return new FetchResult(Status.FAILED, "", null, "", "", 0L, 0L, errorKind);
        }
    }

    private final String ntfyBaseUrl;
    private final long minIntervalMs;
    private final int connectTimeoutMs;
    private final int readTimeoutMs;
    private final AtomicBoolean inFlight = new AtomicBoolean(false);
    private final AtomicReference<HttpURLConnection> activeConnection = new AtomicReference<>();
    private final AtomicInteger cancelEpoch = new AtomicInteger(0);
    private final Object cursorLock = new Object();
    private volatile long lastAttemptMs = 0L;
    private long lastSeq = 0L;
    private long lastTsMs = 0L;

    Ccb1BeaconFetcher() {
        this(DEFAULT_NTFY_BASE_URL, MIN_FETCH_INTERVAL_MS, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
    }

    Ccb1BeaconFetcher(
            String ntfyBaseUrl,
            long minIntervalMs,
            int connectTimeoutMs,
            int readTimeoutMs
    ) {
        String cleanBase = (ntfyBaseUrl == null || ntfyBaseUrl.trim().isEmpty())
                ? DEFAULT_NTFY_BASE_URL
                : ntfyBaseUrl.trim().replaceAll("/+$", "");
        if (!isValidNtfyBaseUrl(cleanBase)) {
            throw new SecurityException("CCB1_FETCH_UNSAFE_BASE_URL: HTTPS (or loopback HTTP) required");
        }
        this.ntfyBaseUrl = cleanBase;
        this.minIntervalMs = Math.max(0L, minIntervalMs);
        this.connectTimeoutMs = Math.max(100, connectTimeoutMs);
        this.readTimeoutMs = Math.max(100, readTimeoutMs);
    }

    static String deriveNtfyTopic(byte[] e2eeMasterKey32, String ownerHash) {
        if (e2eeMasterKey32 == null || e2eeMasterKey32.length != 32) {
            throw new SecurityException("CCB1_KEY_INVALID: 32-byte E2EE master key required");
        }
        if (ownerHash == null) {
            throw new SecurityException("CCB1_OWNER_INVALID: ownerHash required");
        }
        String ownerLower = ownerHash.trim().toLowerCase(Locale.ROOT);
        if (ownerLower.isEmpty() || ownerLower.length() > 128) {
            throw new SecurityException("CCB1_OWNER_INVALID: ownerHash required (1..128 chars)");
        }
        for (int i = 0; i < ownerLower.length(); i++) {
            char c = ownerLower.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                throw new SecurityException("CCB1_OWNER_INVALID: printable non-space ASCII ownerHash required");
            }
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(e2eeMasterKey32, "HmacSHA256"));
            byte[] raw = mac.doFinal((TOPIC_DOMAIN + ownerLower).getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(raw.length * 2);
            for (byte b : raw) {
                hex.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
            }
            return TOPIC_PREFIX + hex.substring(0, 32);
        } catch (Exception e) {
            throw new SecurityException("CCB1_TOPIC_ERROR: HMAC-SHA256 unavailable", e);
        }
    }

    static boolean isValidNtfyBaseUrl(String baseUrl) {
        if (baseUrl == null || baseUrl.trim().isEmpty()) {
            return false;
        }
        try {
            URI uri = URI.create(baseUrl.trim());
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
            String cleanHost = (host.startsWith("[") && host.endsWith("]") && host.length() > 2)
                    ? host.substring(1, host.length() - 1)
                    : host;
            return "http".equals(scheme)
                    && ("127.0.0.1".equals(cleanHost)
                        || "localhost".equalsIgnoreCase(cleanHost)
                        || "::1".equals(cleanHost));
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    void seedCursor(long seq, long tsMs) {
        if (seq < 0L || tsMs < 0L) {
            return;
        }
        synchronized (cursorLock) {
            if (isStrictlyNewer(seq, tsMs, this.lastSeq, this.lastTsMs)) {
                this.lastSeq = seq;
                this.lastTsMs = tsMs;
            }
        }
    }

    void cancelActiveFetch() {
        cancelEpoch.incrementAndGet();
        final HttpURLConnection conn = activeConnection.getAndSet(null);
        if (conn != null) {
            Thread t = new Thread(() -> {
                try {
                    conn.disconnect();
                } catch (Throwable ignored) {
                }
            }, "chaoscontrol-beacon-cancel");
            t.setDaemon(true);
            t.start();
        }
    }

    long lastSeq() {
        synchronized (cursorLock) {
            return lastSeq;
        }
    }

    long lastTsMs() {
        synchronized (cursorLock) {
            return lastTsMs;
        }
    }

    long lastAttemptMs() {
        return lastAttemptMs;
    }

    FetchResult fetchNow(byte[] e2eeMasterKey32, String ownerHash, long nowMs) {
        if (!inFlight.compareAndSet(false, true)) {
            return FetchResult.inFlight();
        }
        try {
            long prevAttempt = lastAttemptMs;
            if (prevAttempt > 0L && nowMs >= prevAttempt && (nowMs - prevAttempt) < minIntervalMs) {
                return FetchResult.rateLimited();
            }
            final String topic;
            try {
                topic = deriveNtfyTopic(e2eeMasterKey32, ownerHash);
            } catch (SecurityException se) {
                return FetchResult.failed("invalid_credentials");
            }
            lastAttemptMs = nowMs;
            final int startCancelEpoch = cancelEpoch.get();

            String urlStr = ntfyBaseUrl + "/" + topic + "/json?poll=1&since=24h";
            String body;
            try {
                body = httpGetBounded(urlStr, startCancelEpoch);
            } catch (BodyTooLargeException bte) {
                return FetchResult.failed("body_too_large");
            } catch (IOException ioe) {
                return FetchResult.failed(MultiTransportFailover.classifyThrowable(ioe));
            }
            return parseAndSelectBestBeacon(body, e2eeMasterKey32, ownerHash, nowMs);
        } finally {
            inFlight.set(false);
        }
    }

    @SuppressWarnings("unchecked")
    private FetchResult parseAndSelectBestBeacon(
            String ndjsonBody,
            byte[] e2eeMasterKey32,
            String ownerHash,
            long nowMs
    ) {
        if (ndjsonBody == null || ndjsonBody.trim().isEmpty()) {
            return FetchResult.noBeacon();
        }
        long curSeq;
        long curTs;
        synchronized (cursorLock) {
            curSeq = this.lastSeq;
            curTs = this.lastTsMs;
        }
        boolean hasBaseline = (curSeq > 0L || curTs > 0L);

        String bestToken = null;
        MultiTransportFailover.DecodedBeacon bestDecoded = null;
        boolean sawMatchingBaseline = false;

        String[] lines = ndjsonBody.split("\\r?\\n");
        for (String line : lines) {
            String trimmedLine = line.trim();
            if (trimmedLine.isEmpty()) {
                continue;
            }
            final Object parsed;
            try {
                parsed = MultiTransportFailover.MiniJsonParser.parse(trimmedLine);
            } catch (RuntimeException ignored) {
                continue;
            }
            if (!(parsed instanceof Map)) {
                continue;
            }
            Map<String, Object> env = (Map<String, Object>) parsed;
            Object eventObj = env.get("event");
            if (!"message".equals(eventObj)) {
                continue;
            }
            Object msgObj = env.get("message");
            if (!(msgObj instanceof String)) {
                continue;
            }
            String token = ((String) msgObj).trim();
            if (!token.startsWith(MultiTransportFailover.CCB1_PREFIX)) {
                continue;
            }
            final MultiTransportFailover.DecodedBeacon decoded;
            try {
                decoded = MultiTransportFailover.decodeCcb1Beacon(
                        token, e2eeMasterKey32, ownerHash, nowMs);
            } catch (SecurityException ignored) {
                continue;
            }
            if (!allCandidatesSafe(decoded)) {
                continue;
            }
            if (hasBaseline) {
                if (decoded.seq < curSeq) {
                    continue;
                }
                if (decoded.seq == curSeq && decoded.tsMs < curTs) {
                    continue;
                }
                if (decoded.seq == curSeq && decoded.tsMs == curTs) {
                    sawMatchingBaseline = true;
                    continue;
                }
            }
            if (bestDecoded == null || isStrictlyNewer(decoded.seq, decoded.tsMs, bestDecoded.seq, bestDecoded.tsMs)) {
                bestDecoded = decoded;
                bestToken = token;
            }
        }

        if (bestDecoded == null) {
            return sawMatchingBaseline ? FetchResult.unchanged(curSeq, curTs) : FetchResult.noBeacon();
        }
        synchronized (cursorLock) {
            if (isStrictlyNewer(bestDecoded.seq, bestDecoded.tsMs, this.lastSeq, this.lastTsMs)) {
                this.lastSeq = bestDecoded.seq;
                this.lastTsMs = bestDecoded.tsMs;
            }
        }
        String tunnelWs = "";
        String lanWs = "";
        for (MultiTransportFailover.Candidate c : bestDecoded.candidates) {
            if (tunnelWs.isEmpty() && MultiTransportFailover.KIND_TUNNEL.equals(c.kind)) {
                tunnelWs = c.wsUrl;
            } else if (lanWs.isEmpty() && MultiTransportFailover.KIND_LAN.equals(c.kind)) {
                lanWs = c.wsUrl;
            }
        }
        return FetchResult.updated(bestToken, bestDecoded, tunnelWs, lanWs);
    }

    private static boolean allCandidatesSafe(MultiTransportFailover.DecodedBeacon decoded) {
        if (decoded == null || decoded.candidates.isEmpty()) {
            return false;
        }
        for (MultiTransportFailover.Candidate c : decoded.candidates) {
            if (!MultiTransportFailover.isValidTransportWsUrl(c.wsUrl)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isStrictlyNewer(long seqA, long tsA, long seqB, long tsB) {
        return seqA > seqB || (seqA == seqB && tsA > tsB);
    }

    private static final class BodyTooLargeException extends IOException {}

    private String httpGetBounded(String urlStr, int expectedCancelEpoch) throws IOException {
        HttpURLConnection conn = null;
        try {
            if (cancelEpoch.get() != expectedCancelEpoch || Thread.currentThread().isInterrupted()) {
                throw new IOException("cancelled");
            }
            URL url = URI.create(urlStr).toURL();
            conn = (HttpURLConnection) url.openConnection();
            activeConnection.set(conn);
            if (cancelEpoch.get() != expectedCancelEpoch || Thread.currentThread().isInterrupted()) {
                conn.disconnect();
                throw new IOException("cancelled");
            }
            conn.setRequestMethod("GET");
            conn.setInstanceFollowRedirects(false);
            conn.setUseCaches(false);
            conn.setConnectTimeout(connectTimeoutMs);
            conn.setReadTimeout(readTimeoutMs);
            conn.setRequestProperty("Accept", "application/x-ndjson, application/json");
            conn.setRequestProperty("User-Agent", "ChaosControl-Android/1.0");
            int code = conn.getResponseCode();
            if (cancelEpoch.get() != expectedCancelEpoch || Thread.currentThread().isInterrupted()) {
                throw new IOException("cancelled");
            }
            if (code != HttpURLConnection.HTTP_OK) {
                throw new IOException("HTTP " + code);
            }
            long contentLen = conn.getContentLengthLong();
            if (contentLen > MAX_BODY_BYTES) {
                throw new BodyTooLargeException();
            }
            try (InputStream is = conn.getInputStream()) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.min(4096, MAX_BODY_BYTES));
                byte[] buf = new byte[4096];
                int total = 0;
                while (true) {
                    int n = is.read(buf);
                    if (n < 0) {
                        break;
                    }
                    total += n;
                    if (total > MAX_BODY_BYTES) {
                        throw new BodyTooLargeException();
                    }
                    bos.write(buf, 0, n);
                }
                if (cancelEpoch.get() != expectedCancelEpoch || Thread.currentThread().isInterrupted()) {
                    throw new IOException("cancelled");
                }
                return bos.toString(StandardCharsets.UTF_8.name());
            }
        } finally {
            if (conn != null) {
                activeConnection.compareAndSet(conn, null);
                conn.disconnect();
            }
        }
    }
}
