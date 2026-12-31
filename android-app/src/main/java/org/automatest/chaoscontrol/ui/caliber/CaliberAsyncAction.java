package org.automatest.chaoscontrol.ui.caliber;

import java.util.Calendar;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TimeZone;

/**
 * Pure-JDK reusable 4-phase Caliber v2.1 interactive action state machine (#390).
 *
 * <p>Covers Refresh, Connect, Retry, Pair, and Mirror controls across:
 * <ol>
 *   <li>Tap (0ms): 0.97 active press scale + light haptic (0ms cut on reduced motion).</li>
 *   <li>Loading: in-flight dedupe lock + OpticalIconSwap (180ms) at fixed min-width (CLS === 0).</li>
 *   <li>Settled: ConfirmPulse (220ms) + CONFIRM haptic + tabular-nums freshness + changed-row diff,
 *       or REJECT haptic + redacted CaliberToastBanner + 1-tap Retry (T19).</li>
 *   <li>Auto-reset: lifecycle-safe 1.2s reset via monotonic generation token (never stuck spinning).</li>
 * </ol>
 *
 * <p>Zero Android framework imports so this contract compiles and executes identically under
 * JDK 17 unit/E2E suites and Android API 35 d8 (--min-api 31).
 */
public final class CaliberAsyncAction {
    public static final double TAP_PRESS_SCALE = 0.97d;
    public static final int OPTICAL_ICON_SWAP_MS = 180;
    public static final int CONFIRM_PULSE_MS = 220;
    public static final long SETTLED_HOLD_MS = 1_200L;
    public static final int MIN_FITTS_TOUCH_DP = CaliberMotionSpec.ANDROID_FITTS_MIN_DP;

    public static final String DEFAULT_IDLE_LABEL = "Refresh";
    public static final String DEFAULT_LOADING_LABEL = "Refreshing\u2026";
    public static final String DEFAULT_SUCCESS_LABEL = "\u2713 Updated";

    public enum Phase {
        IDLE,
        LOADING,
        SUCCESS,
        ERROR
    }

    public enum HapticCue {
        NONE,
        LIGHT_TAP,
        CONFIRM,
        REJECT
    }

    public static final class TransitionResult {
        public final boolean accepted;
        public final long token;
        public final Phase phase;
        public final String displayLabel;
        public final HapticCue haptic;
        public final double tapScale;
        public final int motionDurationMs;
        public final long autoResetDelayMs;
        public final String errorBannerText;
        public final boolean retryAvailable;
        public final boolean preserveFixedMinWidth;

        TransitionResult(
                boolean accepted,
                long token,
                Phase phase,
                String displayLabel,
                HapticCue haptic,
                double tapScale,
                int motionDurationMs,
                long autoResetDelayMs,
                String errorBannerText,
                boolean retryAvailable,
                boolean preserveFixedMinWidth) {
            this.accepted = accepted;
            this.token = token;
            this.phase = Objects.requireNonNull(phase, "phase");
            this.displayLabel = displayLabel == null ? "" : displayLabel;
            this.haptic = Objects.requireNonNull(haptic, "haptic");
            this.tapScale = tapScale;
            this.motionDurationMs = motionDurationMs;
            this.autoResetDelayMs = autoResetDelayMs;
            this.errorBannerText = errorBannerText == null ? "" : errorBannerText;
            this.retryAvailable = retryAvailable;
            this.preserveFixedMinWidth = preserveFixedMinWidth;
        }
    }

    private final String actionVerb;
    private final String idleLabel;
    private final String loadingLabel;
    private final String successLabel;

    private Phase phase = Phase.IDLE;
    private long activeToken = 0L;
    private long lastSuccessEpochMs = 0L;
    private String lastErrorBanner = "";
    private boolean detached = false;

    public CaliberAsyncAction(String actionVerb, String idleLabel, String loadingLabel, String successLabel) {
        this.actionVerb = (actionVerb == null || actionVerb.trim().isEmpty()) ? "Action" : actionVerb.trim();
        this.idleLabel = (idleLabel == null || idleLabel.trim().isEmpty()) ? DEFAULT_IDLE_LABEL : idleLabel.trim();
        this.loadingLabel = (loadingLabel == null || loadingLabel.trim().isEmpty()) ? DEFAULT_LOADING_LABEL : loadingLabel.trim();
        this.successLabel = (successLabel == null || successLabel.trim().isEmpty()) ? DEFAULT_SUCCESS_LABEL : successLabel.trim();
    }

    public static CaliberAsyncAction forRefresh() {
        return new CaliberAsyncAction("Refresh", "Refresh", "Refreshing\u2026", "\u2713 Updated");
    }

    public static CaliberAsyncAction forConnect() {
        return new CaliberAsyncAction("Connect", "Start Agent Relay", "Connecting\u2026", "\u2713 Connected");
    }

    public static CaliberAsyncAction forRetry() {
        return new CaliberAsyncAction("Retry", "Retry", "Retrying\u2026", "\u2713 Connected");
    }

    public static CaliberAsyncAction forRelayRetry() {
        return new CaliberAsyncAction("Retry", "Retry Now", "Retrying\u2026", "\u2713 Retrying");
    }

    public static CaliberAsyncAction forPair() {
        return new CaliberAsyncAction("Pair", "Pair Device", "Pairing\u2026", "\u2713 Paired");
    }

    public static CaliberAsyncAction forMirror() {
        return new CaliberAsyncAction("Mirror", "Mirror & Control", "Opening\u2026", "\u2713 Ready");
    }

    /** Phase 1 + Phase 2: tap feedback + in-flight dedupe lock + OpticalIconSwap. */
    public synchronized TransitionResult tryBegin(long nowMs, boolean reducedMotion) {
        if (detached || phase == Phase.LOADING) {
            return new TransitionResult(
                    false,
                    activeToken,
                    phase,
                    currentDisplayLabelLocked(),
                    HapticCue.NONE,
                    1.0d,
                    0,
                    0L,
                    lastErrorBanner,
                    phase == Phase.ERROR,
                    phase == Phase.LOADING || phase == Phase.SUCCESS);
        }
        activeToken++;
        phase = Phase.LOADING;
        lastErrorBanner = "";
        int swapMs = reducedMotion ? 0 : OPTICAL_ICON_SWAP_MS;
        double pressScale = reducedMotion ? 1.0d : TAP_PRESS_SCALE;
        return new TransitionResult(
                true,
                activeToken,
                Phase.LOADING,
                loadingLabel,
                HapticCue.LIGHT_TAP,
                pressScale,
                swapMs,
                0L,
                "",
                false,
                true);
    }

    /** Phase 3 (Success): ConfirmPulse (220ms) + CONFIRM haptic + freshness stamp + 1.2s auto-reset. */
    public synchronized TransitionResult completeSuccess(long token, long nowMs, boolean reducedMotion) {
        if (detached || phase != Phase.LOADING || token != activeToken) {
            return rejectedStaleLocked();
        }
        phase = Phase.SUCCESS;
        if (nowMs > 0L) {
            lastSuccessEpochMs = nowMs;
        }
        lastErrorBanner = "";
        int pulseMs = reducedMotion ? 0 : CONFIRM_PULSE_MS;
        return new TransitionResult(
                true,
                token,
                Phase.SUCCESS,
                successLabel,
                HapticCue.CONFIRM,
                1.0d,
                pulseMs,
                SETTLED_HOLD_MS,
                "",
                false,
                true);
    }

    /** Phase 3 (Error): REJECT haptic + redacted CaliberToastBanner + 1-tap Retry (T19). */
    public synchronized TransitionResult completeError(long token, Throwable err, long nowMs, boolean reducedMotion) {
        return completeError(token, redactErrorTag(err), nowMs, reducedMotion);
    }

    /** Phase 3 (Error with pre-classified error tag or raw message). */
    public synchronized TransitionResult completeError(long token, String rawError, long nowMs, boolean reducedMotion) {
        if (detached || phase != Phase.LOADING || token != activeToken) {
            return rejectedStaleLocked();
        }
        phase = Phase.ERROR;
        String tag = redactErrorCode(rawError);
        lastErrorBanner = formatErrorBanner(actionVerb, tag);
        int settleMs = reducedMotion ? 0 : OPTICAL_ICON_SWAP_MS;
        return new TransitionResult(
                true,
                token,
                Phase.ERROR,
                idleLabel,
                HapticCue.REJECT,
                1.0d,
                settleMs,
                0L,
                lastErrorBanner,
                true,
                false);
    }

    /** Phase 4: lifecycle-safe auto-reset after 1.2s settled hold. */
    public synchronized TransitionResult onAutoResetTimer(long token) {
        if (detached || phase != Phase.SUCCESS || token != activeToken) {
            return rejectedStaleLocked();
        }
        phase = Phase.IDLE;
        return new TransitionResult(
                true,
                token,
                Phase.IDLE,
                idleLabel,
                HapticCue.NONE,
                1.0d,
                0,
                0L,
                "",
                false,
                false);
    }

    /** Reset back to idle (e.g. dismissing error banner or activity stop). */
    public synchronized void reset() {
        activeToken++;
        phase = Phase.IDLE;
        lastErrorBanner = "";
    }

    /** Lifecycle teardown guard (onDestroy / rotation): invalidates all in-flight tokens. */
    public synchronized void detach() {
        detached = true;
        activeToken++;
        phase = Phase.IDLE;
        lastErrorBanner = "";
    }

    /** Re-enable after detach if an instance is reused. */
    public synchronized void attach() {
        detached = false;
    }

    public synchronized boolean isInFlight() {
        return phase == Phase.LOADING;
    }

    public synchronized boolean isDetached() {
        return detached;
    }

    public synchronized Phase phase() {
        return phase;
    }

    public synchronized long activeToken() {
        return activeToken;
    }

    public synchronized long lastSuccessEpochMs() {
        return lastSuccessEpochMs;
    }

    public synchronized String lastErrorBanner() {
        return lastErrorBanner;
    }

    public String idleLabel() {
        return idleLabel;
    }

    public String loadingLabel() {
        return loadingLabel;
    }

    public String successLabel() {
        return successLabel;
    }

    private String currentDisplayLabelLocked() {
        switch (phase) {
            case LOADING:
                return loadingLabel;
            case SUCCESS:
                return successLabel;
            case ERROR:
            case IDLE:
            default:
                return idleLabel;
        }
    }

    private TransitionResult rejectedStaleLocked() {
        return new TransitionResult(
                false,
                activeToken,
                phase,
                currentDisplayLabelLocked(),
                HapticCue.NONE,
                1.0d,
                0,
                0L,
                lastErrorBanner,
                phase == Phase.ERROR,
                phase == Phase.LOADING || phase == Phase.SUCCESS);
    }

    private static final Set<String> SAFE_ERROR_CODES = createSafeErrorCodes();
    private static final Set<String> SAFE_EXCEPTION_CLASSES = createSafeExceptionClasses();

    private static Set<String> createSafeErrorCodes() {
        Set<String> s = new LinkedHashSet<>();
        s.add("ConfigNotReady");
        s.add("RelayOffline");
        s.add("StreamCertUnavailable");
        s.add("STREAM_CERT_REJECTED");
        s.add("STREAM_CERT_VERIFY_FAILED");
        s.add("STREAM_CERT_EPOCH_REVOKED");
        s.add("STREAM_CERT_EXPIRED");
        s.add("STREAM_CERT_REVOKED");
        s.add("STREAM_CERT_HOST_MISMATCH");
        s.add("USER_TAKEOVER_EPOCH_REVOKED");
        s.add("E2EEDecryptError");
        s.add("HUD_EXCLUSION_INCOMPLETE");
        s.add("SHIZUKU_UNAVAILABLE");
        s.add("SHIZUKU_PERMISSION_DENIED");
        s.add("A11Y_UNSUPPORTED_CMD");
        s.add("A11Y_ERROR");
        s.add("UNSUPPORTED_A11Y_KEY");
        s.add("DISPLAY_EXPIRED_RELAUNCH_REQUIRED");
        s.add("DISPLAY_GROUP_0_ASLEEP");
        s.add("MAIN_DISPLAY_LOCKED");
        s.add("MAIN_DISPLAY_FORBIDDEN");
        s.add("CAPTURE_ERROR");
        s.add("OWNER_PAUSED");
        s.add("BLOCKED_APP_VISIBLE");
        s.add("UNKNOWN_VISIBLE_PACKAGES");
        s.add("FLAG_SECURE_ACTIVE");
        s.add("SECURE_SURFACE_PROTECTED");
        s.add("ERR_CONTROL_LOCK_HELD");
        s.add("ERR_TARGET_OFFLINE");
        s.add("TARGET_OFFLINE");
        s.add("ERR_NOT_ACTIVE_CONTROL_WRITER");
        s.add("ERR_NOT_STREAM_HOST");
        s.add("ERR_TAKEOVER_UNAUTHORIZED");
        s.add("ERR_INVALID_HOST_DEVICE_ID");
        s.add("ERR_UNSUPPORTED_FPS");
        s.add("ERR_STREAM_SESSION_LIMIT_EXCEEDED");
        s.add("ERR_STREAM_VIEWER_LIMIT_EXCEEDED");
        s.add("ERR_FLEET_CONNECTION_LIMIT_EXCEEDED");
        s.add("ERR_SENDER_IDENTITY_SPOOFED");
        s.add("ERR_STREAM_HOST_DST_MISMATCH");
        s.add("STREAM_POP_MISSING");
        s.add("STREAM_POP_INVALID");
        s.add("STREAM_POP_REPLAY");
        s.add("STREAM_POP_EXPIRED");
        s.add("STREAM_POP_REPLAYED");
        s.add("STREAM_POP_SPKI_MISMATCH");
        s.add("STREAM_CERT_SCOPE_FORBIDDEN");
        s.add("STREAM_AUTH_ERROR");
        s.add("PEER_STREAM_AUTH_FAILED");
        s.add("UNLEASED_MUTATION_FORBIDDEN");
        s.add("ENVELOPE_VERIFICATION_FAILED");
        s.add("ENVELOPE_CMD_MISMATCH");
        s.add("FILE_REQ_MAC_INVALID");
        s.add("FILE_TRANSFER_TIMEOUT");
        s.add("FILE_TRANSFER_UNAVAILABLE");
        s.add("FILE_TRANSFER_ERROR");
        s.add("FILE_LIST_FAILED");
        s.add("UPLOAD_INIT_FAILED");
        s.add("UPLOAD_CHUNK_FAILED");
        s.add("DOWNLOAD_INIT_FAILED");
        s.add("DOWNLOAD_CHUNK_FAILED");
        s.add("PATH_FORBIDDEN");
        s.add("SYMLINK_REFUSED");
        s.add("SECRET_PATH_BLOCKED");
        s.add("HASH_MISMATCH");
        s.add("SIZE_LIMIT_EXCEEDED");
        s.add("CANCELLED");
        s.add("INVALID_CHUNK");
        s.add("TRANSFER_NOT_FOUND");
        s.add("RATE_LIMITED");
        s.add("E2EE_REQUIRED");
        s.add("NOT_REGULAR_FILE");
        s.add("UNKNOWN_FILE_VERB");
        s.add("ERR_UNKNOWN_TARGET");
        s.add("ERR_TARGET_MISMATCH");
        s.add("ERR_SELF_ROUTE_FORBIDDEN");
        s.add("ERR_SENDER_IDENTITY_UNBOUND");
        s.add("IO_ERROR");
        s.add("OEM_FREEZE_DETECTED");
        return Collections.unmodifiableSet(s);
    }

    private static Set<String> createSafeExceptionClasses() {
        Set<String> s = new LinkedHashSet<>();
        s.add("SocketTimeoutException");
        s.add("UnknownHostException");
        s.add("ConnectException");
        s.add("SSLHandshakeException");
        s.add("SSLPeerUnverifiedException");
        s.add("SSLException");
        s.add("SocketException");
        s.add("EOFException");
        s.add("NoRouteToHostException");
        s.add("ProtocolException");
        s.add("MalformedURLException");
        s.add("IOException");
        s.add("JSONException");
        s.add("IllegalStateException");
        s.add("IllegalArgumentException");
        s.add("SecurityException");
        s.add("GeneralSecurityException");
        s.add("AEADBadTagException");
        s.add("TimeoutException");
        s.add("InterruptedException");
        return Collections.unmodifiableSet(s);
    }

    /** Redacts any Throwable to a bracketed safe class token such as [SocketTimeoutException]. */
    public static String redactErrorTag(Throwable t) {
        if (t == null) {
            return "[NetworkError]";
        }
        String simple = t.getClass().getSimpleName();
        return redactErrorCode(simple);
    }

    /**
     * Strictly allowlists known exception class names, HTTP 3-digit codes, and safe app/stream
     * enum codes. All URLs, hostnames, JWTs, Bearer strings, and unknown inputs collapse to
     * {@code [NetworkError]}.
     */
    public static String redactErrorCode(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "[NetworkError]";
        }
        String clean = raw.trim();
        if (clean.startsWith("[") && clean.endsWith("]") && clean.length() > 2) {
            clean = clean.substring(1, clean.length() - 1).trim();
        }
        if (clean.isEmpty() || clean.length() > 64) {
            return "[NetworkError]";
        }
        // Check exact non-secret enum and exception allowlists BEFORE substring heuristics
        // so structured codes like STREAM_AUTH_ERROR are never mangled to [NetworkError].
        if (SAFE_ERROR_CODES.contains(clean)) {
            return "[" + clean + "]";
        }
        if (SAFE_EXCEPTION_CLASSES.contains(clean)) {
            return "[" + clean + "]";
        }
        String lower = clean.toLowerCase(Locale.ROOT);
        if (lower.contains("://")
                || lower.contains("?")
                || lower.contains("@")
                || lower.contains("token")
                || lower.contains("secret")
                || lower.contains("bearer")
                || lower.contains("auth")
                || lower.contains("password")
                || lower.contains("apikey")
                || lower.contains("ghp_")
                || clean.startsWith("eyJ")) {
            return "[NetworkError]";
        }
        if (lower.startsWith("http ")) {
            String rest = clean.substring(5).trim();
            if (rest.length() >= 3
                    && isAsciiDigit(rest.charAt(0))
                    && isAsciiDigit(rest.charAt(1))
                    && isAsciiDigit(rest.charAt(2))
                    && (rest.length() == 3 || rest.charAt(3) == ' ')) {
                return "[HTTP " + rest.substring(0, 3) + "]";
            }
            return "[HTTP Error]";
        }
        if (lower.contains("timeout")) {
            return "[SocketTimeoutException]";
        }
        if (lower.contains("unknownhost")) {
            return "[UnknownHostException]";
        }
        if (lower.contains("ssl") || lower.contains("tls") || lower.contains("handshake")) {
            return "[SSLHandshakeException]";
        }
        if (lower.contains("connect")) {
            return "[ConnectException]";
        }
        return "[NetworkError]";
    }

    /**
     * Maps a safe redacted error code to calm, actionable Caliber v2.1 recovery guidance.
     * Never echoes raw URLs, hostnames, tokens, or stack traces.
     */
    public static String guidanceForErrorCode(String rawCode) {
        String tag = redactErrorCode(rawCode);
        String code = tag.substring(1, tag.length() - 1);
        switch (code) {
            case "ERR_TARGET_OFFLINE":
            case "TARGET_OFFLINE":
                return "Target device is offline or suspended. Wake it and check its relay connection.";
            case "SHIZUKU_UNAVAILABLE":
            case "SHIZUKU_PERMISSION_DENIED":
                return "Shizuku is not running on the target phone. Start Shizuku or enable Accessibility fallback.";
            case "A11Y_UNSUPPORTED_CMD":
            case "A11Y_ERROR":
                return "Accessibility fallback could not complete this action on the target phone.";
            case "DISPLAY_GROUP_0_ASLEEP":
            case "MAIN_DISPLAY_LOCKED":
                return "Target screen is asleep or locked. Enable Wake sleeping screen or unlock the device.";
            case "MAIN_DISPLAY_FORBIDDEN":
                return "Main display mirroring is disabled on the target device. Enable it in Owner Policy.";
            case "DISPLAY_EXPIRED_RELAUNCH_REQUIRED":
                return "Target virtual display expired. Tap Retry to reopen the session.";
            case "FLAG_SECURE_ACTIVE":
            case "SECURE_SURFACE_PROTECTED":
                return "Target screen is showing a protected app (FLAG_SECURE). Mirroring resumes when closed.";
            case "BLOCKED_APP_VISIBLE":
            case "OWNER_PAUSED":
                return "Target device paused mirroring due to owner privacy policy.";
            case "ERR_CONTROL_LOCK_HELD":
                return "Another paired controller currently holds control on this device.";
            case "USER_TAKEOVER_EPOCH_REVOKED":
                return "Control was reclaimed on the host device. Tap Retry to sync a fresh session.";
            case "STREAM_AUTH_ERROR":
            case "STREAM_CERT_REJECTED":
            case "STREAM_CERT_VERIFY_FAILED":
            case "STREAM_CERT_EXPIRED":
            case "STREAM_CERT_REVOKED":
            case "STREAM_CERT_EPOCH_REVOKED":
            case "STREAM_POP_INVALID":
            case "STREAM_POP_EXPIRED":
            case "STREAM_POP_REPLAY":
                return "Stream authorization needs refresh. Tap Retry to request a new peer certificate.";
            case "OEM_FREEZE_DETECTED":
                return "OEM background freezer paused the relay. Allow background activity and auto-launch.";
            case "CAPTURE_ERROR":
                return "Target screen capture failed. Tap Retry to restart capture.";
            default:
                return "Connection interrupted " + tag + ". Tap Retry to reconnect.";
        }
    }

    public static String formatErrorBanner(String actionVerb, String redactedTag) {
        String verb = (actionVerb == null || actionVerb.trim().isEmpty()) ? "Action" : actionVerb.trim();
        String tag = redactErrorCode(redactedTag);
        return verb + " failed " + tag;
    }

    private static boolean isAsciiDigit(char c) {
        return c >= '0' && c <= '9';
    }

    /** Formats tabular-nums freshness timestamp: "Updated just now" or "Updated HH:MM". */
    public static String formatFreshnessTimestamp(long lastUpdatedMs, long nowMs) {
        return formatFreshnessTimestamp(lastUpdatedMs, nowMs, TimeZone.getDefault());
    }

    public static String formatFreshnessTimestamp(long lastUpdatedMs, long nowMs, TimeZone tz) {
        if (lastUpdatedMs <= 0L) {
            return "Not synced yet";
        }
        long ageMs = Math.max(0L, nowMs - lastUpdatedMs);
        if (ageMs < 60_000L) {
            return "Updated just now";
        }
        TimeZone effectiveTz = tz == null ? TimeZone.getTimeZone("UTC") : tz;
        Calendar cal = Calendar.getInstance(effectiveTz, Locale.US);
        cal.setTimeInMillis(lastUpdatedMs);
        return String.format(
                Locale.US,
                "Updated %02d:%02d",
                cal.get(Calendar.HOUR_OF_DAY),
                cal.get(Calendar.MINUTE));
    }

    /**
     * Formats tabular-nums relative peer staleness age using server_time_ms - last_seen_ms,
     * e.g. "Online · 2s ago" or "Offline · 31m ago".
     */
    public static String formatPeerStaleness(
            boolean online,
            boolean disconnectedByUser,
            long lastSeenMs,
            long serverTimeMs) {
        String relAge = formatCompactRelativeAge(lastSeenMs, serverTimeMs);
        if (disconnectedByUser) {
            return relAge.isEmpty() ? "Disconnected" : ("Disconnected \u00b7 " + relAge);
        }
        if (online) {
            return relAge.isEmpty() ? "Online \u00b7 0s ago" : ("Online \u00b7 " + relAge);
        }
        return relAge.isEmpty() ? "Offline" : ("Offline \u00b7 " + relAge);
    }

    public static String formatCompactRelativeAge(long lastSeenMs, long serverTimeMs) {
        if (lastSeenMs <= 0L || serverTimeMs <= 0L) {
            return "";
        }
        long deltaSec = Math.max(0L, (serverTimeMs - lastSeenMs) / 1_000L);
        if (deltaSec < 60L) {
            return deltaSec + "s ago";
        }
        long mins = deltaSec / 60L;
        if (mins < 60L) {
            return mins + "m ago";
        }
        long hrs = mins / 60L;
        if (hrs < 24L) {
            return hrs + "h ago";
        }
        long days = hrs / 24L;
        return days + "d ago";
    }

    public static String peerFingerprint(
            String nickname,
            String slot,
            String transport,
            boolean online,
            boolean disconnectedByUser) {
        return (nickname == null ? "" : nickname.trim())
                + "|" + (slot == null ? "" : slot.trim())
                + "|" + (transport == null ? "" : transport.trim())
                + "|" + online
                + "|" + disconnectedByUser;
    }

    /** Returns only peer IDs whose state changed since the previous snapshot (soft row highlight). */
    public static Set<String> detectChangedPeerIds(
            Map<String, String> previousFingerprints,
            Map<String, String> currentFingerprints) {
        if (currentFingerprints == null || currentFingerprints.isEmpty()) {
            return Collections.emptySet();
        }
        if (previousFingerprints == null || previousFingerprints.isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> changed = new LinkedHashSet<>();
        for (Map.Entry<String, String> entry : currentFingerprints.entrySet()) {
            String id = entry.getKey();
            String cur = entry.getValue();
            String prev = previousFingerprints.get(id);
            if (prev == null || !Objects.equals(prev, cur)) {
                changed.add(id);
            }
        }
        return Collections.unmodifiableSet(changed);
    }
}
