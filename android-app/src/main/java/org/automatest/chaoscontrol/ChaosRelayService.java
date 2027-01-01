package org.automatest.chaoscontrol;

import android.app.KeyguardManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.PowerManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLSocketFactory;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Android 14-17 hardened Foreground Service holding the outbound TLS 1.3 WebSocket
 * to the ChaosControl Relay so AI agents can execute background VirtualDisplay tasks anytime.
 * Supports ChaosEnvelope v2 and v3 Zero-Trust E2EE owner-locked admission, shaft-mcp mobile actions,
 * live screen mirroring (`stream.*`), and Relay M:N fleet presence (`device_hello`), rename, and disconnect.
 */
public final class ChaosRelayService extends Service {
    static final String ACTION_START = "org.automatest.chaoscontrol.START_RELAY";
    static final String ACTION_STOP = "org.automatest.chaoscontrol.STOP_RELAY";
    static final String ACTION_RETRY_NOW = "org.automatest.chaoscontrol.RETRY_NOW";
    static final String ACTION_SYNC_SCREEN_WAKE = "org.automatest.chaoscontrol.SYNC_SCREEN_WAKE";
    private static final String CHANNEL_ID = "chaos_control_bridge_v2";
    private static final String LEGACY_CHANNEL_ID = "chaos_control_bridge";
    private static final int NOTIF_ID = 7101;
    static final int RECOVERY_NOTIF_ID = 7102;
    static final int RECOVERY_JOB_ID = 7102;
    private static final Set<String> CANONICAL_RELAY_QUERY_KEYS = new HashSet<>(
            Arrays.asList("role", "slot", "nickname", "platform", "reconnect", "subslot_device_id"));

    interface StreamListener {
        void onStreamMessage(JSONObject msg);
    }

    private static final String LOG_TAG = "ChaosRelayService";
    private static final String KEY_PEER_STREAM_CERT_JSON = "peer_stream_cert_json";
    private static final long PEER_STREAM_CERT_MIN_REMAINING_MS = 60_000L;
    private static final long PEER_STREAM_CERT_MAX_TTL_MS = 30L * 24L * 60L * 60L * 1000L;
    private static final long PEER_STREAM_CERT_MAX_FUTURE_SKEW_MS = 60_000L;
    private static final SecureRandom STREAM_NONCE_RNG = new SecureRandom();
    private static volatile StreamListener activeStreamListener = null;
    private static volatile Rfc6455TlsWebSocket activeSocketRef = null;
    private static volatile String activeRelayDeviceIdRef = "";
    private volatile String activeRelayDeviceId = "";
    private static final Object STREAM_TX_LOCK = new Object();
    private static ExecutorService streamTxExec = null;
    private static final Object STREAM_KEY_LOCK = new Object();
    private static volatile KeyPair cachedStreamKeyPair = null;

    private final Object streamPumpLock = new Object();
    private ScheduledExecutorService streamPumpExec = null;
    private ScheduledFuture<?> streamPumpFuture = null;
    private volatile String streamPumpLastFrameHash = "";
    private volatile boolean streamPumpSecureNoticeSent = false;
    private volatile StreamE2eeKeyExchange.SessionKey activeStreamE2eeSession = null;

    static void setStreamListener(StreamListener listener) {
        activeStreamListener = listener;
    }

    static KeyPair getOrCreateDeviceStreamKeyPair() {
        synchronized (STREAM_KEY_LOCK) {
            if (cachedStreamKeyPair != null) {
                return cachedStreamKeyPair;
            }
            try {
                ChaosEnvelopeVerifier.ensureDeviceHardwareKey(ChaosEnvelopeVerifier.KEYSTORE_ALIAS_DEVICE_EC);
                KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
                ks.load(null);
                java.security.Key key = ks.getKey(ChaosEnvelopeVerifier.KEYSTORE_ALIAS_DEVICE_EC, null);
                Certificate cert = ks.getCertificate(ChaosEnvelopeVerifier.KEYSTORE_ALIAS_DEVICE_EC);
                if (key instanceof PrivateKey && cert != null && cert.getPublicKey() != null) {
                    cachedStreamKeyPair = new KeyPair(cert.getPublicKey(), (PrivateKey) key);
                    return cachedStreamKeyPair;
                }
            } catch (Throwable t) {
                if (ChaosConfigStore.isTransientKeystoreError(t)) {
                    Log.w(LOG_TAG, "AndroidKeyStore transiently locked; preserving vault credentials and using ephemeral P-256: "
                            + t.getClass().getSimpleName());
                } else {
                    Log.w(LOG_TAG, "AndroidKeyStore stream key unavailable, using ephemeral P-256: "
                            + t.getClass().getSimpleName());
                }
            }
            try {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
                kpg.initialize(new ECGenParameterSpec("secp256r1"));
                cachedStreamKeyPair = kpg.generateKeyPair();
                return cachedStreamKeyPair;
            } catch (Exception e) {
                throw new IllegalStateException("EC P-256 KeyPair generation failed", e);
            }
        }
    }

    static void storePeerStreamCert(Context ctx, JSONObject cert) {
        if (ctx == null || cert == null) {
            return;
        }
        try {
            SharedPreferences prefs = ctx.getApplicationContext()
                    .getSharedPreferences("chaos_control_prefs", Context.MODE_PRIVATE);
            prefs.edit().putString(KEY_PEER_STREAM_CERT_JSON, cert.toString()).apply();
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed storing peer_stream_cert: " + t.getClass().getSimpleName());
        }
    }

    static void clearStoredPeerStreamCert(Context ctx) {
        if (ctx == null) {
            return;
        }
        try {
            SharedPreferences prefs = ctx.getApplicationContext()
                    .getSharedPreferences("chaos_control_prefs", Context.MODE_PRIVATE);
            prefs.edit().putString(KEY_PEER_STREAM_CERT_JSON, "").apply();
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed clearing peer_stream_cert: " + t.getClass().getSimpleName());
        }
    }

    static boolean isPeerStreamCertValidForKey(JSONObject cert, byte[] spkiDer, long nowMs) {
        return isPeerStreamCertValidForKey(
                cert, spkiDer, resolvePinnedOwnerSpkiB64Static(null), 1, null, "", nowMs);
    }

    static boolean isPeerStreamCertValidForKey(Context ctx, JSONObject cert, byte[] spkiDer, long nowMs) {
        return isPeerStreamCertValidForKey(ctx, cert, spkiDer, "", nowMs);
    }

    static boolean isPeerStreamCertValidForKey(
            Context ctx,
            JSONObject cert,
            byte[] spkiDer,
            String targetHost,
            long nowMs
    ) {
        int minEpoch = 1;
        Set<String> revoked = null;
        if (ctx != null) {
            try {
                ChaosConfigStore cfg = ChaosConfigStore.get(ctx);
                minEpoch = Math.max(1, cfg.minStreamCertEpoch());
                revoked = cfg.revokedSpkis();
            } catch (Throwable t) {
                Log.w(LOG_TAG, "Fail-closed peer stream cert policy load error: " + t.getClass().getSimpleName());
                return false;
            }
        }
        return isPeerStreamCertValidForKey(
                cert, spkiDer, resolvePinnedOwnerSpkiB64Static(ctx), minEpoch, revoked, targetHost, nowMs);
    }

    static boolean isPeerStreamCertValidForKey(
            JSONObject cert,
            byte[] spkiDer,
            String ownerSpkiB64,
            long nowMs
    ) {
        return isPeerStreamCertValidForKey(cert, spkiDer, ownerSpkiB64, 1, null, "", nowMs);
    }

    static boolean isPeerStreamCertValidForKey(
            JSONObject cert,
            byte[] spkiDer,
            String ownerSpkiB64,
            int minCertEpoch,
            Set<String> revokedSpkis,
            String targetHost,
            long nowMs
    ) {
        if (cert == null || spkiDer == null || spkiDer.length == 0
                || ownerSpkiB64 == null || ownerSpkiB64.trim().isEmpty()) {
            return false;
        }
        try {
            String schema = cert.optString("schema", "");
            Set<String> schemaPermittedOps = ChaosEnvelopeVerifier.allowedOpsForPeerCertSchema(schema);
            if (schemaPermittedOps == null) {
                return false;
            }
            byte[] ownerSpkiDer = Base64.getDecoder().decode(ownerSpkiB64.trim());
            if (ownerSpkiDer == null || ownerSpkiDer.length == 0) {
                return false;
            }
            String expectedOwnerSha = ChaosEnvelopeVerifier.sha256Hex(ownerSpkiDer);
            String certOwnerSha = cert.optString("owner_spki_sha256", "").trim().toLowerCase(Locale.ROOT);
            if (certOwnerSha.length() != 64 || !MessageDigest.isEqual(
                    expectedOwnerSha.getBytes(StandardCharsets.US_ASCII),
                    certOwnerSha.getBytes(StandardCharsets.US_ASCII))) {
                return false;
            }
            String expectedViewerSha = ChaosEnvelopeVerifier.sha256Hex(spkiDer);
            String certViewerSha = cert.optString("viewer_device_spki_sha256", "").trim().toLowerCase(Locale.ROOT);
            if (certViewerSha.length() != 64 || !MessageDigest.isEqual(
                    expectedViewerSha.getBytes(StandardCharsets.US_ASCII),
                    certViewerSha.getBytes(StandardCharsets.US_ASCII))) {
                return false;
            }
            String certEnrolledSha = "";
            if (cert.has("enrolled_device_spki_sha256")) {
                if (cert.isNull("enrolled_device_spki_sha256")) {
                    return false;
                }
                Object rawEnrolled = cert.opt("enrolled_device_spki_sha256");
                if (!(rawEnrolled instanceof String) || !ChaosEnvelopeVerifier.isLowerHex64((String) rawEnrolled)) {
                    return false;
                }
                certEnrolledSha = (String) rawEnrolled;
            }
            if (revokedSpkis != null) {
                byte[] viewerBytes = certViewerSha.getBytes(StandardCharsets.US_ASCII);
                byte[] enrolledBytes = certEnrolledSha.isEmpty()
                        ? null
                        : certEnrolledSha.getBytes(StandardCharsets.US_ASCII);
                for (String rev : revokedSpkis) {
                    if (rev == null) continue;
                    String cleanRev = rev.trim().toLowerCase(Locale.ROOT);
                    if (cleanRev.length() == 64) {
                        byte[] revBytes = cleanRev.getBytes(StandardCharsets.US_ASCII);
                        if (MessageDigest.isEqual(viewerBytes, revBytes)) {
                            return false;
                        }
                        if (enrolledBytes != null && MessageDigest.isEqual(enrolledBytes, revBytes)) {
                            return false;
                        }
                    }
                }
            }
            long certEpoch = cert.optLong("cert_epoch", 0L);
            long issuedAtMs = cert.optLong("issued_at_ms", 0L);
            long expiresAtMs = cert.optLong("expires_at_ms", 0L);
            if (certEpoch < Math.max(1, minCertEpoch) || issuedAtMs <= 0L || expiresAtMs <= issuedAtMs) {
                return false;
            }
            if ((expiresAtMs - issuedAtMs) > PEER_STREAM_CERT_MAX_TTL_MS) {
                return false;
            }
            if (issuedAtMs > nowMs + PEER_STREAM_CERT_MAX_FUTURE_SKEW_MS) {
                return false;
            }
            if (expiresAtMs <= nowMs + PEER_STREAM_CERT_MIN_REMAINING_MS) {
                return false;
            }
            String hostScope = cert.optString("host_scope", "").trim();
            if (hostScope.isEmpty()) {
                return false;
            }
            String cleanTarget = targetHost == null ? "" : targetHost.trim();
            if (!"*".equals(hostScope) && !cleanTarget.isEmpty() && !hostScope.equals(cleanTarget)) {
                return false;
            }
            JSONArray ops = cert.optJSONArray("allowed_ops");
            if (ops == null || ops.length() == 0) {
                return false;
            }
            boolean hasStreamStart = false;
            boolean hasFileOp = false;
            for (int i = 0; i < ops.length(); i++) {
                String op = ops.optString(i, "");
                if (!schemaPermittedOps.contains(op)) {
                    return false;
                }
                if ("stream.start".equals(op)) {
                    hasStreamStart = true;
                }
                if (ChaosEnvelopeVerifier.FILE_CAPABILITY_ALLOWED_OPS.contains(op)) {
                    hasFileOp = true;
                }
            }
            if (!hasStreamStart && !hasFileOp) {
                return false;
            }
            String sigB64 = cert.optString("signature_b64", "").trim();
            if (sigB64.isEmpty()) {
                return false;
            }
            byte[] sigDer = Base64.getDecoder().decode(sigB64);
            byte[] transcript = ChaosEnvelopeVerifier.canonicalPeerStreamCertJson(cert)
                    .getBytes(StandardCharsets.UTF_8);
            PublicKey ownerPub = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(ownerSpkiDer));
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(ownerPub);
            sig.update(transcript);
            return sig.verify(sigDer);
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean isRelayConnected() {
        return activeSocketRef != null;
    }

    static String activeRelayDeviceIdOrNick(Context ctx) {
        String did = activeRelayDeviceIdRef;
        String nick = ctx != null ? ChaosConfigStore.get(ctx).deviceNickname() : "";
        if (did != null && ChaosEnvelopeVerifier.isValidStreamTargetHost(did.trim())) {
            return did.trim();
        }
        if (nick != null && ChaosEnvelopeVerifier.isValidStreamTargetHost(nick.trim())) {
            return nick.trim();
        }
        if ((did == null || did.trim().isEmpty()) && (nick == null || nick.trim().isEmpty())) {
            return "";
        }
        return ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(did, nick);
    }

    static String deriveCanonicalMobileDeviceId(String spkiSha256) {
        if (spkiSha256 == null) {
            return "";
        }
        String norm = spkiSha256.trim().toLowerCase(Locale.ROOT);
        if (norm.length() == 64 && norm.matches("^[0-9a-f]{64}$")) {
            return "dev-android-" + norm.substring(0, 12);
        }
        return "";
    }

    static boolean hasValidPeerStreamCert(Context ctx) {
        return hasValidPeerStreamCert(ctx, "");
    }

    static boolean hasValidPeerStreamCert(Context ctx, String targetHost) {
        return hasValidPeerCertForOp(ctx, targetHost, "stream.start");
    }

    static boolean hasValidPeerCertForOp(Context ctx, String targetHost, String requiredOp) {
        if (ctx == null) {
            return false;
        }
        try {
            JSONObject cert = getStoredPeerStreamCert(ctx);
            if (cert == null) {
                return false;
            }
            KeyPair kp = getOrCreateDeviceStreamKeyPair();
            boolean ok = isPeerStreamCertValidForKey(
                    ctx, cert, kp.getPublic().getEncoded(), targetHost, System.currentTimeMillis());
            if (!ok) {
                clearStoredPeerStreamCert(ctx);
                return false;
            }
            if (requiredOp != null && !requiredOp.isEmpty()) {
                return ChaosEnvelopeVerifier.certGrantsOp(cert, requiredOp);
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static JSONObject buildStreamCertRequest(
            KeyPair kp,
            byte[] e2eeKey32,
            String viewerNick,
            String targetHost,
            String requestId,
            String nonce,
            long tsMs
    ) throws Exception {
        if (kp == null || kp.getPrivate() == null || kp.getPublic() == null) {
            throw new IllegalArgumentException("Device ECDSA P-256 keypair required");
        }
        if (e2eeKey32 == null || e2eeKey32.length != 32) {
            throw new IllegalStateException("E2EE master key (32 bytes) required for stream.cert_request");
        }
        String cleanNick = viewerNick == null ? "" : viewerNick.trim();
        if (cleanNick.isEmpty() || cleanNick.length() > 64 || cleanNick.indexOf('|') >= 0) {
            throw new IllegalArgumentException("Valid viewer nickname (1..64 printable ASCII chars without '|') required");
        }
        for (int i = 0; i < cleanNick.length(); i++) {
            char ch = cleanNick.charAt(i);
            if (ch < 0x20 || ch > 0x7E) {
                throw new IllegalArgumentException("Viewer nickname must be printable ASCII");
            }
        }
        byte[] spkiDer = kp.getPublic().getEncoded();
        String spkiB64 = Base64.getEncoder().encodeToString(spkiDer);
        String spkiSha256 = ChaosEnvelopeVerifier.sha256Hex(spkiDer);

        byte[] popTranscript = ("CHAOS_STREAM_CERT_POP|v1|" + spkiB64 + "|" + nonce + "|" + tsMs)
                .getBytes(StandardCharsets.UTF_8);
        Signature ecdsa = Signature.getInstance("SHA256withECDSA");
        ecdsa.initSign(kp.getPrivate());
        ecdsa.update(popTranscript);
        String popSigB64 = Base64.getEncoder().encodeToString(ecdsa.sign());

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(e2eeKey32, "HmacSHA256"));
        byte[] macMsg = ("CHAOS_STREAM_CERT_REQ|v1|" + cleanNick + "|" + spkiSha256 + "|" + nonce + "|" + tsMs)
                .getBytes(StandardCharsets.UTF_8);
        byte[] macRaw = mac.doFinal(macMsg);
        StringBuilder hexSb = new StringBuilder(macRaw.length * 2);
        for (byte b : macRaw) {
            hexSb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        }

        JSONObject req = new JSONObject()
                .put("type", "stream.cert_request")
                .put("request_id", requestId)
                .put("viewer_nickname", cleanNick)
                .put("viewer_device_spki_b64", spkiB64)
                .put("nonce", nonce)
                .put("ts_ms", tsMs)
                .put("pop_sig_b64", popSigB64)
                .put("auth_mac_hex", hexSb.toString());
        if (targetHost != null && !targetHost.trim().isEmpty()) {
            req.put("host_device_id", targetHost.trim());
        }
        return req;
    }

    static boolean certGrantsFileTransfer(JSONObject cert) {
        return ChaosEnvelopeVerifier.certGrantsAllFileTransferOps(cert);
    }

    static boolean certGrantsOp(JSONObject cert, String requiredOp) {
        return ChaosEnvelopeVerifier.certGrantsOp(cert, requiredOp);
    }

    static String nextStreamCertRequestId() {
        byte[] nonceBytes = new byte[16];
        STREAM_NONCE_RNG.nextBytes(nonceBytes);
        return "cert-" + ChaosEnvelopeVerifier.sha256Hex(nonceBytes).substring(0, 16);
    }

    static boolean requestPeerStreamCertIfNeeded(Context ctx, String targetHost) {
        return requestPeerStreamCertIfNeededWithId(ctx, targetHost, nextStreamCertRequestId());
    }

    static boolean requestPeerStreamCertIfNeededWithId(Context ctx, String targetHost, String explicitReqId) {
        if (ctx == null || activeSocketRef == null) {
            return false;
        }
        final String canonicalTargetHost = (targetHost == null || targetHost.trim().isEmpty())
                ? ""
                : ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(targetHost, "");
        try {
            JSONObject storedCert = getStoredPeerStreamCert(ctx);
            if (hasValidPeerStreamCert(ctx, canonicalTargetHost)
                    && certGrantsFileTransfer(storedCert)
                    && certMatchesEnrolledDeviceSpki(ctx, storedCert)) {
                return false;
            }
            ChaosConfigStore cfg = ChaosConfigStore.get(ctx);
            byte[] e2eeKey = cfg.e2eeKeyBytesOrNull();
            if (e2eeKey == null || e2eeKey.length != 32) {
                Log.w(LOG_TAG, "Cannot request peer_stream_cert: E2EE master key unavailable");
                ShizukuBridgeManager.get(ctx).appendLog(
                        AuditLogBuffer.Category.SECURITY,
                        AuditLogBuffer.Level.ERROR,
                        "Stream cert request failed: E2EE master key unavailable.");
                return false;
            }
            KeyPair kp = getOrCreateDeviceStreamKeyPair();
            byte[] nonceBytes = new byte[16];
            STREAM_NONCE_RNG.nextBytes(nonceBytes);
            String nonceHex = ChaosEnvelopeVerifier.sha256Hex(nonceBytes).substring(0, 32);
            String reqId = (explicitReqId != null && !explicitReqId.trim().isEmpty())
                    ? explicitReqId.trim()
                    : ("cert-" + nonceHex.substring(0, 16));
            JSONObject req = buildStreamCertRequest(
                    kp,
                    e2eeKey,
                    cfg.deviceNickname(),
                    canonicalTargetHost,
                    reqId,
                    nonceHex,
                    System.currentTimeMillis());
            return sendStreamMessageAsync(req);
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed requesting peer_stream_cert: " + t.getClass().getSimpleName());
            ShizukuBridgeManager.get(ctx).appendLog(
                    AuditLogBuffer.Category.ERRORS,
                    AuditLogBuffer.Level.ERROR,
                    "Stream cert request error: "
                            + MultiTransportFailover.redactSensitive(AuditLogBuffer.formatRedactedThrowable(t)));
            return false;
        }
    }

    static boolean certMatchesEnrolledDeviceSpki(Context ctx, JSONObject cert) {
        if (ctx == null || cert == null) {
            return false;
        }
        String expected = ChaosConfigStore.get(ctx).deviceSpkiSha256().trim().toLowerCase(Locale.ROOT);
        if (expected.length() != 64 || !expected.matches("^[0-9a-f]{64}$")) {
            return true;
        }
        String actual = cert.optString("enrolled_device_spki_sha256", "").trim().toLowerCase(Locale.ROOT);
        return actual.length() == 64 && MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.US_ASCII),
                actual.getBytes(StandardCharsets.US_ASCII));
    }

    static JSONObject getStoredPeerStreamCert(Context ctx) {
        if (ctx == null) {
            return null;
        }
        try {
            SharedPreferences prefs = ctx.getApplicationContext()
                    .getSharedPreferences("chaos_control_prefs", Context.MODE_PRIVATE);
            String raw = prefs.getString(KEY_PEER_STREAM_CERT_JSON, "");
            if (raw == null || raw.trim().isEmpty()) {
                return null;
            }
            return new JSONObject(raw.trim());
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed reading stored peer_stream_cert: " + t.getClass().getSimpleName());
            return null;
        }
    }

    static JSONObject buildAuthenticatedStreamPayload(
            Context ctx,
            String cmd,
            String targetHost,
            long generationEpoch,
            JSONObject body
    ) throws Exception {
        String canonicalHost = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(targetHost, "");
        JSONObject cert = getStoredPeerStreamCert(ctx);
        KeyPair kp = getOrCreateDeviceStreamKeyPair();
        byte[] spkiDer = kp.getPublic().getEncoded();
        byte[] nonceBytes = new byte[16];
        STREAM_NONCE_RNG.nextBytes(nonceBytes);
        String nonceHex = ChaosEnvelopeVerifier.sha256Hex(nonceBytes).substring(0, 32);
        return ChaosEnvelopeVerifier.buildAuthenticatedStreamMessage(
                cert, kp.getPrivate(), spkiDer, cmd, canonicalHost, generationEpoch,
                nonceHex, System.currentTimeMillis(), body);
    }

    /**
     * Builds an authenticated cross-OS E2EE file transfer message (`file.*`, #410) bound to
     * the owner-signed PeerStreamCapabilityCert + ECDSA P-256 PoP.
     */
    static JSONObject buildAuthenticatedFilePayload(
            Context ctx,
            String fileVerb,
            String targetHost,
            long generationEpoch,
            String requestId,
            JSONObject body
    ) throws Exception {
        String canonicalHost = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(targetHost, "");
        KeyPair kp = getOrCreateDeviceStreamKeyPair();
        String viewerSpkiSha = ChaosEnvelopeVerifier.sha256Hex(kp.getPublic().getEncoded());
        byte[] e2eeKey = ChaosConfigStore.get(ctx).e2eeKeyBytesOrNull();
        // #423: Bind stream_pop directly to the explicit file.* verb (requires PeerStreamCapabilityCert v2).
        JSONObject msg = buildAuthenticatedStreamPayload(ctx, fileVerb, canonicalHost, generationEpoch, body);
        String cleanReqId = requestId == null ? "" : requestId.trim();
        msg.put("type", fileVerb);
        msg.put("cmd", fileVerb);
        msg.put("request_id", cleanReqId);
        if (e2eeKey != null && e2eeKey.length == 32) {
            String seqStr = (body != null && body.has("seq") && !body.isNull("seq")) ? String.valueOf(body.opt("seq")) : "";
            String sizeStr = (body != null && body.has("size") && !body.isNull("size")) ? String.valueOf(body.opt("size")) : "";
            String mac = FileTransferClient.computeFileRequestMac(
                    e2eeKey,
                    fileVerb,
                    canonicalHost,
                    viewerSpkiSha,
                    cleanReqId,
                    body == null ? "" : body.optString("transfer_id", ""),
                    seqStr,
                    body == null ? "" : body.optString("path", ""),
                    body == null ? "" : body.optString("filename", ""),
                    sizeStr,
                    body == null ? "" : body.optString("sha256", ""),
                    body == null ? "" : body.optString("chunk_sha256", ""));
            msg.put("file_req_mac", mac);
        }
        return msg;
    }

    static String resolvePinnedOwnerSpkiB64Static(Context ctx) {
        String sealed = SealedConfig.OWNER_ECDSA_SPKI_B64;
        if (sealed != null && !sealed.trim().isEmpty() && !sealed.contains("REPLACE_WITH_")) {
            return sealed.trim();
        }
        if (ctx == null) {
            return "";
        }
        try {
            SharedPreferences prefs = ctx.getApplicationContext()
                    .getSharedPreferences("chaos_control_prefs", Context.MODE_PRIVATE);
            String stored = prefs.getString(ChaosConfigStore.KEY_SEALED_OWNER_SPKI_B64, "");
            return stored == null ? "" : stored.trim();
        } catch (Throwable t) {
            Log.w(LOG_TAG, "Failed reading owner SPKI from prefs: " + t.getClass().getSimpleName());
            return "";
        }
    }

    private String resolvePinnedOwnerSpkiB64() {
        return resolvePinnedOwnerSpkiB64Static(getApplicationContext());
    }

    private void startStreamFramePump(
            final ShizukuBridgeManager mgr,
            final ChaosConfigStore cfg,
            final String replySrcId,
            final String dstViewerId,
            final String hostTarget,
            final int requestedFps,
            final String screen,
            final int displayId,
            final int maxWidth,
            final int quality,
            final StreamE2eeKeyExchange.SessionKey e2eeSession
    ) {
        final int boundedFps = Math.max(1, Math.min(30, requestedFps));
        final long periodMs = Math.max(33L, Math.round(1000.0 / boundedFps));
        final String canonicalHostId = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(hostTarget, replySrcId);
        final String[] lastCaptureErrCode = new String[]{""};
        final int[] consecutiveFatalErrors = new int[]{0};
        final int MAX_CONSECUTIVE_FATAL_CAPTURE_ERRORS = 3;
        synchronized (streamPumpLock) {
            stopStreamFramePumpLocked();
            activeStreamE2eeSession = e2eeSession;
            streamPumpLastFrameHash = "";
            streamPumpSecureNoticeSent = false;
            if (streamPumpExec == null || streamPumpExec.isShutdown() || streamPumpExec.isTerminated()) {
                streamPumpExec = Executors.newSingleThreadScheduledExecutor(r -> {
                    Thread t = new Thread(r, "chaoscontrol-stream-pump");
                    t.setDaemon(true);
                    return t;
                });
            }
            // #402: scheduleWithFixedDelay prevents 30Hz catch-up hammering + 3-strike fatal stop & VD cleanup.
            streamPumpFuture = streamPumpExec.scheduleWithFixedDelay(() -> {
                try {
                    if (activeSocketRef == null) {
                        stopStreamFramePump();
                        screenWakePolicy.onSessionEnd("stream_socket_closed");
                        return;
                    }
                    JSONObject frameReq = new JSONObject()
                            .put("cmd", "stream.frame")
                            .put("screen", screen)
                            .put("display_id", displayId)
                            .put("max_width", maxWidth)
                            .put("quality", quality)
                            .put("viewer_visible", true)
                            .put("owner_allow_main_display", cfg.allowMainDisplay())
                            .put("owner_paused", cfg.isPaused())
                            .put("owner_blocked_packages", new JSONArray(cfg.blockedPackages()));
                    JSONObject res = mgr.executeRpc(frameReq);
                    if (res == null) {
                        return;
                    }
                    String st = res.optString("state", "");
                    if ("IDLE_LINK_REST".equals(st)) {
                        stopStreamFramePump();
                        screenWakePolicy.onSessionEnd("stream_idle");
                        return;
                    }
                    if ("SECURE_SURFACE_PROTECTED".equals(st)) {
                        consecutiveFatalErrors[0] = 0;
                        if (!streamPumpSecureNoticeSent) {
                            streamPumpSecureNoticeSent = true;
                            JSONObject secStatus = new JSONObject()
                                    .put("type", "stream.status")
                                    .put("src_device_id", canonicalHostId)
                                    .put("dst_device_id", dstViewerId)
                                    .put("host_device_id", canonicalHostId)
                                    .put("payload", res);
                            sendStreamMessageAsync(secStatus);
                        }
                        return;
                    }
                    streamPumpSecureNoticeSent = false;
                    if (!res.optBoolean("ok", true)) {
                        String errCode = res.optString("error_code", "CAPTURE_ERROR");
                        consecutiveFatalErrors[0]++;
                        if (!errCode.equals(lastCaptureErrCode[0])
                                || consecutiveFatalErrors[0] >= MAX_CONSECUTIVE_FATAL_CAPTURE_ERRORS) {
                            lastCaptureErrCode[0] = errCode;
                            res.put("target_fps", 0);
                            mgr.appendLog(
                                    AuditLogBuffer.Category.ERRORS,
                                    AuditLogBuffer.Level.WARN,
                                    "Stream frame pump capture error ("
                                            + MultiTransportFailover.redactSensitive(errCode)
                                            + ", strike " + consecutiveFatalErrors[0] + "/"
                                            + MAX_CONSECUTIVE_FATAL_CAPTURE_ERRORS + ").");
                            JSONObject errStatus = new JSONObject()
                                    .put("type", "stream.status")
                                    .put("src_device_id", canonicalHostId)
                                    .put("dst_device_id", dstViewerId)
                                    .put("host_device_id", canonicalHostId)
                                    .put("payload", res);
                            sendStreamMessageAsync(errStatus);
                        }
                        if (consecutiveFatalErrors[0] >= MAX_CONSECUTIVE_FATAL_CAPTURE_ERRORS) {
                            stopStreamFramePump();
                            screenWakePolicy.onSessionEnd("stream_pump_fatal_backoff");
                            if (displayId != 0 && !"main".equalsIgnoreCase(screen)) {
                                try {
                                    mgr.executeRpc(new JSONObject().put("cmd", "stop_bg"));
                                } catch (Throwable ignoredCleanup) {
                                }
                            }
                        }
                        return;
                    }
                    consecutiveFatalErrors[0] = 0;
                    lastCaptureErrCode[0] = "";
                    if (res.optBoolean("rate_limited_skip", false)) {
                        return;
                    }
                    String b64 = res.optString("jpeg_base64", res.optString("frame_b64", ""));
                    if (b64.isEmpty()) {
                        return;
                    }
                    String frameHash = ChaosEnvelopeVerifier.sha256Hex(b64.getBytes(StandardCharsets.UTF_8));
                    if (frameHash.equals(streamPumpLastFrameHash)) {
                        return; // 0-fps idle dedup
                    }
                    streamPumpLastFrameHash = frameHash;
                    long tsMs = System.currentTimeMillis();
                    final boolean useEphemeral = e2eeSession != null;
                    byte[] e2eeKey = useEphemeral ? e2eeSession.copyKeyBytesOrNull() : cfg.e2eeKeyBytesOrNull();
                    if (e2eeKey == null || e2eeKey.length != 32) {
                        if (!useEphemeral) {
                            Log.w(LOG_TAG, "Skipping stream.frame: E2EE master key unavailable (Blind Relay forbids plaintext)");
                            mgr.appendLog(
                                    AuditLogBuffer.Category.SECURITY,
                                    AuditLogBuffer.Level.ERROR,
                                    "Stream frame pump skipped frame: E2EE master key unavailable.");
                        }
                        return;
                    }
                    final byte[] ctAndTag;
                    final byte[] iv = new byte[12];
                    final String dispLabel = displayId >= 0 ? ("display-" + displayId) : "display-0";
                    try {
                        byte[] rawFrame = java.util.Base64.getDecoder().decode(b64);
                        STREAM_NONCE_RNG.nextBytes(iv);
                        String sessionIdForAad = useEphemeral ? e2eeSession.sessionId() : "";
                        byte[] aad = StreamE2eeKeyExchange.buildFrameAad(
                                canonicalHostId, dispLabel, tsMs, sessionIdForAad);
                        ctAndTag = StreamE2eeKeyExchange.encryptFrame(e2eeKey, iv, rawFrame, aad);
                    } finally {
                        if (useEphemeral) {
                            java.util.Arrays.fill(e2eeKey, (byte) 0);
                        }
                    }
                    res.remove("jpeg_base64");
                    res.remove("frame_b64");
                    res.remove("image_b64");
                    res.put("e2ee_alg", "AES-256-GCM");
                    if (useEphemeral) {
                        res.put("e2ee_key_mode", StreamE2eeKeyExchange.KEX_SUITE);
                        res.put("e2ee_session_id", e2eeSession.sessionId());
                    } else {
                        res.remove("e2ee_key_mode");
                        res.remove("e2ee_session_id");
                    }
                    res.put("e2ee_nonce_b64", java.util.Base64.getEncoder().encodeToString(iv));
                    res.put("e2ee_ciphertext_b64", java.util.Base64.getEncoder().encodeToString(ctAndTag));
                    res.put("display_id", dispLabel);
                    res.put("target_fps", boundedFps);
                    res.put("ts_ms", tsMs);
                    res.put("sent_at_ms", tsMs);
                    JSONObject frameMsg = new JSONObject()
                            .put("type", "stream.frame")
                            .put("src_device_id", canonicalHostId)
                            .put("dst_device_id", dstViewerId)
                            .put("host_device_id", canonicalHostId)
                            .put("payload", res);
                    sendStreamMessageAsync(frameMsg);
                } catch (Throwable t) {
                    Log.w(LOG_TAG, "Stream frame pump tick failed: " + t.getClass().getSimpleName());
                    mgr.appendLog(
                            AuditLogBuffer.Category.ERRORS,
                            AuditLogBuffer.Level.ERROR,
                            "Stream frame pump error: "
                                    + MultiTransportFailover.redactSensitive(AuditLogBuffer.formatRedactedThrowable(t)));
                }
            }, 0L, periodMs, TimeUnit.MILLISECONDS);
        }
    }

    private void stopStreamFramePumpLocked() {
        if (streamPumpFuture != null) {
            streamPumpFuture.cancel(true);
            streamPumpFuture = null;
        }
        if (activeStreamE2eeSession != null) {
            activeStreamE2eeSession.destroy();
            activeStreamE2eeSession = null;
        }
        streamPumpLastFrameHash = "";
        streamPumpSecureNoticeSent = false;
    }

    private void stopStreamFramePump() {
        synchronized (streamPumpLock) {
            stopStreamFramePumpLocked();
        }
    }

    private void shutdownStreamFramePump() {
        synchronized (streamPumpLock) {
            stopStreamFramePumpLocked();
            if (streamPumpExec != null) {
                streamPumpExec.shutdownNow();
                streamPumpExec = null;
            }
        }
    }

    private static ExecutorService getOrCreateStreamTxExecutor() {
        synchronized (STREAM_TX_LOCK) {
            if (streamTxExec == null || streamTxExec.isShutdown() || streamTxExec.isTerminated()) {
                streamTxExec = Executors.newSingleThreadExecutor(r -> {
                    Thread t = new Thread(r, "chaoscontrol-stream-tx");
                    t.setDaemon(true);
                    return t;
                });
            }
            return streamTxExec;
        }
    }

    private static void shutdownStreamTxExecutor() {
        synchronized (STREAM_TX_LOCK) {
            if (streamTxExec != null) {
                streamTxExec.shutdownNow();
                streamTxExec = null;
            }
        }
    }

    static boolean sendStreamMessageAsync(JSONObject msg) {
        final Rfc6455TlsWebSocket ws = activeSocketRef;
        if (ws == null || msg == null) {
            return false;
        }
        try {
            getOrCreateStreamTxExecutor().execute(() -> {
                try {
                    ws.sendText(msg.toString());
                } catch (Throwable ignored) {
                }
            });
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static String buildRelayWsUrl(String rawUrl, String nickname, boolean sendReconnect)
            throws java.io.UnsupportedEncodingException {
        return buildRelayWsUrl(rawUrl, nickname, null, sendReconnect);
    }

    static String buildRelayWsUrl(
            String rawUrl,
            String nickname,
            String subslotDeviceId,
            boolean sendReconnect
    ) throws java.io.UnsupportedEncodingException {
        if (rawUrl == null) {
            throw new IllegalArgumentException("Relay URL must not be null");
        }
        String trimmed = rawUrl.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Relay URL must not be blank");
        }
        if (trimmed.indexOf('#') >= 0) {
            throw new IllegalArgumentException("Fragment forbidden in relay URL");
        }
        int qIdx = trimmed.indexOf('?');
        String base = qIdx >= 0 ? trimmed.substring(0, qIdx) : trimmed;
        String rawQuery = qIdx >= 0 ? trimmed.substring(qIdx + 1) : "";
        StringBuilder query = new StringBuilder();
        if (!rawQuery.isEmpty()) {
            for (String part : rawQuery.split("&")) {
                if (part.isEmpty()) {
                    continue;
                }
                int eqIdx = part.indexOf('=');
                String rawKey = eqIdx >= 0 ? part.substring(0, eqIdx) : part;
                String decodedKey;
                try {
                    decodedKey = URLDecoder.decode(rawKey, StandardCharsets.UTF_8.name());
                } catch (IllegalArgumentException ignored) {
                    decodedKey = rawKey;
                }
                if (CANONICAL_RELAY_QUERY_KEYS.contains(decodedKey.toLowerCase(Locale.ROOT))) {
                    continue;
                }
                if (query.length() > 0) {
                    query.append('&');
                }
                query.append(part);
            }
        }
        String safeNick = nickname == null ? "" : nickname;
        String encNick = URLEncoder.encode(safeNick, StandardCharsets.UTF_8.name());
        if (query.length() > 0) {
            query.append('&');
        }
        query.append("role=phone&slot=mobile&nickname=").append(encNick).append("&platform=android");
        String safeSubslot = subslotDeviceId == null ? "" : subslotDeviceId.trim();
        if (!safeSubslot.isEmpty()) {
            query.append("&subslot_device_id=")
                    .append(URLEncoder.encode(safeSubslot, StandardCharsets.UTF_8.name()));
        }
        if (sendReconnect) {
            query.append("&reconnect=1");
        }
        return base + "?" + query;
    }

    private final RelayReconnectStateMachine reconnectState = new RelayReconnectStateMachine();
    private final MultiTransportFailover.FailoverPlanner failoverPlanner =
            new MultiTransportFailover.FailoverPlanner();
    private final Ccb1BeaconFetcher beaconFetcher = new Ccb1BeaconFetcher();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile boolean destroyed = false;
    private final Runnable pendingNetworkDebounceRunnable = () -> {
        if (destroyed) {
            return;
        }
        RelayReconnectStateMachine.NetworkChangeDecision dec =
                reconnectState.flushPendingNetworkChange(System.currentTimeMillis());
        applyNetworkDecision(dec, reconnectState.currentFingerprint());
    };
    private ConnectivityManager.NetworkCallback networkCallback;
    private final OemFreezeGapDetector oemFreezeGapDetector = new OemFreezeGapDetector();
    private final ExecutorService rpcPool = Executors.newFixedThreadPool(2);
    private final ScheduledExecutorService heartbeatExec = Executors.newSingleThreadScheduledExecutor();
    private final ChaosEnvelopeVerifier envelopeVerifier = new ChaosEnvelopeVerifier();

    private PowerManager.WakeLock wakeLock;
    private PowerManager.WakeLock screenWakeLock;
    private final Object screenWakeLockGuard = new Object();
    private final ScreenWakeHoldPolicy screenWakePolicy = new ScreenWakeHoldPolicy(
            new ScreenWakeHoldPolicy.WakeBackend() {
                @Override
                public boolean isDeviceAwakeAndUnlocked() {
                    try {
                        PowerManager pm = getSystemService(PowerManager.class);
                        KeyguardManager km = getSystemService(KeyguardManager.class);
                        if (pm == null || !pm.isInteractive()) {
                            return false;
                        }
                        if (km != null && (km.isKeyguardLocked() || km.isDeviceLocked())) {
                            return false;
                        }
                        return true;
                    } catch (Throwable ignored) {
                        return false;
                    }
                }

                @Override
                public boolean isDisplayAwake() {
                    try {
                        PowerManager pm = getSystemService(PowerManager.class);
                        return pm != null && pm.isInteractive();
                    } catch (Throwable ignored) {
                        return false;
                    }
                }

                @Override
                @SuppressWarnings("deprecation")
                public void acquireScreenHold(long boundedTimeoutMs) {
                    synchronized (screenWakeLockGuard) {
                        try {
                            PowerManager pm = getSystemService(PowerManager.class);
                            if (pm == null) {
                                return;
                            }
                            if (screenWakeLock == null) {
                                // SCREEN_DIM_WAKE_LOCK without ON_AFTER_RELEASE:
                                // keeps the display lit only while active and sleeps promptly on release.
                                screenWakeLock = pm.newWakeLock(
                                        PowerManager.SCREEN_DIM_WAKE_LOCK,
                                        "ChaosControl::ActiveSessionScreenWake");
                                screenWakeLock.setReferenceCounted(false);
                            }
                            screenWakeLock.acquire(boundedTimeoutMs);
                        } catch (Throwable ignored) {
                        }
                    }
                }

                @Override
                @SuppressWarnings("deprecation")
                public boolean wakeDisplayAndAcquireHold(long boundedTimeoutMs) {
                    boolean woke = false;
                    synchronized (screenWakeLockGuard) {
                        try {
                            PowerManager pm = getSystemService(PowerManager.class);
                            if (pm != null) {
                                PowerManager.WakeLock pulse = pm.newWakeLock(
                                        PowerManager.SCREEN_DIM_WAKE_LOCK | PowerManager.ACQUIRE_CAUSES_WAKEUP,
                                        "ChaosControl::SessionWakePulse");
                                pulse.setReferenceCounted(false);
                                pulse.acquire(Math.min(boundedTimeoutMs, 5_000L));
                                try {
                                    pulse.release();
                                } catch (Throwable ignored) {
                                }
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                    try {
                        JSONObject wakeRes = ShizukuBridgeManager.get(ChaosRelayService.this)
                                .executeRpc(new JSONObject().put("cmd", "internal.wake_display_panel"));
                        woke = wakeRes != null && wakeRes.optBoolean("ok", false);
                    } catch (Throwable ignored) {
                    }
                    if (woke || isDisplayAwake()) {
                        acquireScreenHold(boundedTimeoutMs);
                        return true;
                    }
                    return false;
                }

                @Override
                public void restoreDisplaySleep() {
                    releaseScreenHold();
                    try {
                        ShizukuBridgeManager.get(ChaosRelayService.this)
                                .executeRpc(new JSONObject().put("cmd", "internal.sleep_display_panel"));
                    } catch (Throwable ignored) {
                    }
                }

                @Override
                public void releaseScreenHold() {
                    synchronized (screenWakeLockGuard) {
                        try {
                            if (screenWakeLock != null && screenWakeLock.isHeld()) {
                                screenWakeLock.release();
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            }
    );

    @Override
    public void onCreate() {
        super.onCreate();
        ensureChannel();
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        ChaosGuideOverlayManager.get(this).setOnUserStopCallback(mgr::onUserStopGuide);
        registerNetworkCallback();
    }

    private void registerNetworkCallback() {
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm == null || networkCallback != null) {
                return;
            }
            ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    handleNetworkEvent(cm, network, null, true);
                }

                @Override
                public void onLost(Network network) {
                    if (destroyed) {
                        return;
                    }
                    long lostHandle = network != null ? network.getNetworkHandle() : -1L;
                    RelayReconnectStateMachine.NetworkChangeDecision dec =
                            reconnectState.onNetworkLost(lostHandle, System.currentTimeMillis());
                    if (!reconnectState.hasPendingNetworkChange()) {
                        mainHandler.removeCallbacks(pendingNetworkDebounceRunnable);
                    }
                    applyNetworkDecision(dec, RelayReconnectStateMachine.NetworkFingerprint.offline());
                }

                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                    handleNetworkEvent(cm, network, caps, true);
                }
            };
            if (Build.VERSION.SDK_INT >= 24) {
                cm.registerDefaultNetworkCallback(cb);
                networkCallback = cb;
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    handleNetworkEvent(cm, active, cm.getNetworkCapabilities(active), true);
                }
            }
        } catch (Throwable t) {
            Log.w(LOG_TAG, "NetworkCallback registration skipped: " + t.getClass().getSimpleName());
        }
    }

    private void handleNetworkEvent(
            ConnectivityManager cm,
            Network network,
            NetworkCapabilities providedCaps,
            boolean connected
    ) {
        if (destroyed) {
            return;
        }
        if (!connected || network == null) {
            mainHandler.removeCallbacks(pendingNetworkDebounceRunnable);
            RelayReconnectStateMachine.NetworkFingerprint offlineFp =
                    RelayReconnectStateMachine.NetworkFingerprint.offline();
            applyNetworkDecision(
                    reconnectState.onNetworkFingerprintChanged(offlineFp, System.currentTimeMillis()),
                    offlineFp);
            return;
        }
        NetworkCapabilities caps = providedCaps;
        if (caps == null && cm != null) {
            try {
                caps = cm.getNetworkCapabilities(network);
            } catch (Throwable ignored) {
                caps = null;
            }
        }
        int mask = 0;
        boolean validated = false;
        if (caps != null) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                mask |= RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_WIFI;
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                mask |= RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_CELLULAR;
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
                mask |= RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_ETHERNET;
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                mask |= RelayReconnectStateMachine.NetworkFingerprint.TRANSPORT_VPN;
            }
            validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        }
        RelayReconnectStateMachine.NetworkFingerprint fp =
                new RelayReconnectStateMachine.NetworkFingerprint(
                        network.getNetworkHandle(), mask, validated, true);
        RelayReconnectStateMachine.NetworkChangeDecision dec =
                reconnectState.onNetworkFingerprintChanged(fp, System.currentTimeMillis());
        if (dec.action == RelayReconnectStateMachine.NetworkChangeDecision.Action.DEBOUNCE_PENDING) {
            if (destroyed) {
                return;
            }
            mainHandler.removeCallbacks(pendingNetworkDebounceRunnable);
            mainHandler.postDelayed(
                    pendingNetworkDebounceRunnable,
                    RelayReconnectStateMachine.NETWORK_CHANGE_DEBOUNCE_MS);
            return;
        }
        if (dec.action != RelayReconnectStateMachine.NetworkChangeDecision.Action.IGNORED) {
            mainHandler.removeCallbacks(pendingNetworkDebounceRunnable);
        }
        applyNetworkDecision(dec, fp);
    }

    private void applyNetworkDecision(
            RelayReconnectStateMachine.NetworkChangeDecision dec,
            RelayReconnectStateMachine.NetworkFingerprint fp
    ) {
        if (dec == null || dec.action == RelayReconnectStateMachine.NetworkChangeDecision.Action.IGNORED) {
            return;
        }
        if (dec.action == RelayReconnectStateMachine.NetworkChangeDecision.Action.OFFLINE) {
            if (reconnectState.isRunning() && activeSocketRef == null) {
                ShizukuBridgeManager.get(this).setRelayState("NO_NETWORK");
                updateNotification("Waiting for validated network...");
            }
            return;
        }
        if (dec.action == RelayReconnectStateMachine.NetworkChangeDecision.Action.WAKE_RESET
                && fp != null
                && fp.isWifiOrEthernet()) {
            failoverPlanner.resetLanCircuit();
        }
        if (dec.shouldWake && dec.threadToInterrupt instanceof Thread) {
            ((Thread) dec.threadToInterrupt).interrupt();
        }
    }

    private void unregisterNetworkCallback() {
        mainHandler.removeCallbacks(pendingNetworkDebounceRunnable);
        ConnectivityManager.NetworkCallback cb = networkCallback;
        networkCallback = null;
        if (cb == null) {
            return;
        }
        try {
            ConnectivityManager cm = getSystemService(ConnectivityManager.class);
            if (cm != null) {
                cm.unregisterNetworkCallback(cb);
            }
        } catch (Throwable ignored) {
        }
    }

    private void wakeReconnectForNetworkChange() {
        Object loopThread = reconnectState.onNetworkChanged();
        if (loopThread instanceof Thread) {
            ((Thread) loopThread).interrupt();
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            ShizukuBridgeManager.get(this).appendLog("Stopping Agent Relay & releasing background screen...");
            stopEverything();
            ChaosConfigStore.get(this).setRelayEnabled(false);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_SYNC_SCREEN_WAKE.equals(action)) {
            ChaosConfigStore syncCfg = ChaosConfigStore.get(this);
            screenWakePolicy.onSettingChanged(
                    syncCfg.keepScreenAwakeDuringSession() || syncCfg.wakeScreenForSession());
            if (!reconnectState.isRunning()) {
                stopSelf(startId);
            }
            return START_NOT_STICKY;
        }

        if (SealedConfig.SEALED_MODE) {
            try {
                SealedConfig.assertSealedOrThrow();
            } catch (SecurityException se) {
                ShizukuBridgeManager.get(this).appendLog("SEALED GUARD BLOCKED STARTUP: " + se.getMessage());
                stopSelf();
                return START_NOT_STICKY;
            }
        }

        boolean isRetryNow = ACTION_RETRY_NOW.equals(action);
        if (isRetryNow) {
            failoverPlanner.resetForManualRetry();
            beaconFetcher.cancelActiveFetch();
            Object pendingSock = reconnectState.pendingUnauthedSocket();
            Object wakeThread = reconnectState.requestManualRetry();
            closeAndInterrupt(pendingSock, wakeThread);
            if (reconnectState.isRunning()) {
                return START_STICKY;
            }
        }

        promoteToForeground("Connecting outbound WSS to Agent Relay...");
        clearPostUpdateRecovery(this);
        boolean explicitStart = intent != null && (ACTION_START.equals(action) || isRetryNow);
        RelayReconnectStateMachine.StartDecision decision =
                reconnectState.onActionStart(explicitStart, startId);
        if (explicitStart) {
            ChaosConfigStore cfg = ChaosConfigStore.get(this);
            if (PackageReplacedReceiver.hasValidRelayConfig(
                    cfg.wsUrl(), cfg.tunnelWsUrl(), cfg.lanWsUrl(), cfg.ccb1Beacon(), cfg.secretHex())) {
                reconnectState.runIfCurrentGeneration(
                        decision.explicitReconnectGen, () -> cfg.setRelayEnabled(true));
            }
        }
        if (decision.shouldStartLoop) {
            acquireWakeLock();
            ShizukuBridgeManager.get(this).ensureBoundAsync();
            startReconnectLoop(decision.loopGen);
        }
        return START_STICKY;
    }

    private static long computeBeaconAgeMs(ChaosConfigStore cfg, long nowMs) {
        long lastTs = cfg.ccb1LastTsMs();
        return lastTs > 0L ? Math.max(0L, nowMs - lastTs) : -1L;
    }

    private boolean tryFetchCcb1Beacon(
            ChaosConfigStore cfg,
            ShizukuBridgeManager mgr,
            String ownerHash,
            long nowMs
    ) {
        if (!cfg.ccb1AutoFetchEnabled() || ownerHash == null || ownerHash.isEmpty()) {
            return false;
        }
        byte[] e2eeKey = cfg.e2eeKeyBytesOrNull();
        if (e2eeKey == null || e2eeKey.length != 32) {
            return false;
        }
        Ccb1BeaconFetcher.FetchResult res = beaconFetcher.fetchNow(e2eeKey, ownerHash, nowMs);
        if (res.status == Ccb1BeaconFetcher.Status.UPDATED) {
            cfg.updateFailoverTransports(
                    res.tunnelWsUrl.isEmpty() ? null : res.tunnelWsUrl,
                    res.lanWsUrl.isEmpty() ? null : res.lanWsUrl,
                    res.beaconToken);
            cfg.updateCcb1Cursor(res.seq, res.tsMs);
            failoverPlanner.markTunnelBeaconRefreshed(nowMs);
            mgr.appendLog("CCB1 beacon updated (seq=" + res.seq + "); tunnel circuit half-open.");
            return true;
        }
        if (res.status == Ccb1BeaconFetcher.Status.FAILED && !res.errorKind.isEmpty()) {
            mgr.appendLog("CCB1 beacon fetch skipped (" + MultiTransportFailover.redactSensitive(res.errorKind) + ").");
        }
        return false;
    }

    private boolean isCurrentLoop(Thread self) {
        return reconnectState.isCurrentLoop(self);
    }

    private void startReconnectLoop(long expectedLoopGen) {
        final Thread loopThread = new Thread(() -> {
            final Thread self = Thread.currentThread();
            int attempt = 0;
            int candidateIdx = 0;
            boolean coldStartBeaconAttempted = false;
            ShizukuBridgeManager mgr = ShizukuBridgeManager.get(ChaosRelayService.this);
            ChaosConfigStore cfg = ChaosConfigStore.get(ChaosRelayService.this);
            final String ownerHash = (SealedConfig.OWNER_SUB_PBKDF2_SHA256 != null
                    && !SealedConfig.OWNER_SUB_PBKDF2_SHA256.contains("REPLACE_WITH_"))
                    ? SealedConfig.OWNER_SUB_PBKDF2_SHA256
                    : "";

            // Restore persisted Sticky LKG and monotonic CCB1 cursor across restarts.
            if (!cfg.lkgKind().isEmpty() && !cfg.lkgWsUrl().isEmpty()) {
                failoverPlanner.setStickyLkg(cfg.lkgKind(), cfg.lkgWsUrl(), cfg.lkgSucceededAtMs());
            }
            beaconFetcher.seedCursor(cfg.ccb1LastSeq(), cfg.ccb1LastTsMs());

            while (isCurrentLoop(self)) {
                boolean manualRetry = reconnectState.consumeManualRetry();
                if (reconnectState.isOffline() && !manualRetry) {
                    mgr.setRelayState("NO_NETWORK");
                    mgr.updateTransportDiagnostics(
                            "",
                            "offline",
                            0L,
                            computeBeaconAgeMs(cfg, System.currentTimeMillis()),
                            failoverPlanner.diagnosticsSummary(System.currentTimeMillis()));
                    updateNotification("Waiting for validated network...");
                    try {
                        Thread.sleep(15_000L);
                    } catch (InterruptedException ignored) {
                        if (!isCurrentLoop(self)) {
                            break;
                        }
                        if (reconnectState.consumeNetworkWake()) {
                            if (reconnectState.consumeAttemptReset()) {
                                attempt = 0;
                            }
                            candidateIdx = 0;
                            continue;
                        }
                        break;
                    }
                    continue;
                }

                long nowMs = System.currentTimeMillis();
                String secret = cfg.secretHex().trim();
                if (!ChaosConfigStore.isValidRelaySecretHex(secret)) {
                    mgr.setRelayState("CONFIG NEEDED");
                    mgr.appendLog("Pairing Secret missing or invalid.");
                    reconnectState.onConfigMissing(self);
                    stopSelf();
                    return;
                }

                if (manualRetry) {
                    tryFetchCcb1Beacon(cfg, mgr, ownerHash, nowMs);
                    if (!isCurrentLoop(self)) break;
                    failoverPlanner.resetForManualRetry();
                    attempt = 0;
                    candidateIdx = 0;
                }

                List<MultiTransportFailover.Candidate> allCandidates = MultiTransportFailover.buildCandidates(
                        cfg.wsUrl(),
                        cfg.tunnelWsUrl(),
                        cfg.lanWsUrl(),
                        cfg.ccb1Beacon(),
                        cfg.e2eeKeyBytesOrNull(),
                        ownerHash,
                        nowMs);

                if (allCandidates.isEmpty() || (failoverPlanner.stickyLkg() == null && !coldStartBeaconAttempted)) {
                    coldStartBeaconAttempted = true;
                    boolean fetched = tryFetchCcb1Beacon(cfg, mgr, ownerHash, nowMs);
                    if (!isCurrentLoop(self)) break;
                    if (fetched) {
                        nowMs = System.currentTimeMillis();
                        allCandidates = MultiTransportFailover.buildCandidates(
                                cfg.wsUrl(),
                                cfg.tunnelWsUrl(),
                                cfg.lanWsUrl(),
                                cfg.ccb1Beacon(),
                                cfg.e2eeKeyBytesOrNull(),
                                ownerHash,
                                nowMs);
                    }
                }

                if (allCandidates.isEmpty()) {
                    mgr.setRelayState("CONFIG NEEDED");
                    mgr.appendLog("Relay/Tunnel/LAN URL missing or invalid.");
                    reconnectState.onConfigMissing(self);
                    stopSelf();
                    return;
                }

                RelayReconnectStateMachine.NetworkFingerprint fp = reconnectState.currentFingerprint();
                boolean isWifiOrEthernet = fp == null || fp.isWifiOrEthernet();
                boolean isCellularOnly = fp != null && fp.isCellularOnly();

                List<MultiTransportFailover.Candidate> candidates = failoverPlanner.planCandidates(
                        allCandidates, isWifiOrEthernet, isCellularOnly, nowMs);
                if (candidates.isEmpty()) {
                    long nextDelay = failoverPlanner.nextEligibleDelayMs(
                            allCandidates, isWifiOrEthernet, isCellularOnly, nowMs);
                    if (nextDelay < 0L) {
                        nextDelay = RelayReconnectStateMachine.computeReconnectBackoffMs(
                                attempt, ThreadLocalRandom.current().nextDouble());
                    }
                    long waitMs = Math.max(
                            RelayReconnectStateMachine.MIN_RECONNECT_BACKOFF_MS,
                            Math.min(RelayReconnectStateMachine.MAX_RECONNECT_BACKOFF_MS, nextDelay));
                    long waitSeconds = Math.max(1L, (waitMs + 500L) / 1_000L);
                    String summary = failoverPlanner.diagnosticsSummary(nowMs);
                    mgr.updateTransportDiagnostics(
                            "", "circuits_open", nowMs + waitMs, computeBeaconAgeMs(cfg, nowMs), summary);
                    mgr.setRelayState("RECONNECTING");
                    updateNotification("All paths cooling down · retry in " + waitSeconds + "s...");
                    try {
                        Thread.sleep(waitMs);
                    } catch (InterruptedException ignored) {
                        if (!isCurrentLoop(self)) {
                            break;
                        }
                        if (reconnectState.consumeNetworkWake()) {
                            if (reconnectState.consumeAttemptReset()) {
                                attempt = 0;
                            }
                            candidateIdx = 0;
                            continue;
                        }
                        break;
                    }
                    continue;
                }

                final MultiTransportFailover.Candidate candidate =
                        MultiTransportFailover.selectNext(candidates, candidateIdx);
                final MultiTransportFailover.Candidate nextCandidate =
                        candidates.size() > 1 ? MultiTransportFailover.selectNext(candidates, candidateIdx + 1) : null;
                final String activeKind = candidate.kind;
                ScheduledFuture<?> pinger = null;
                Rfc6455TlsWebSocket createdWs = null;
                long authedSessionMs = 0L;
                boolean attemptSucceeded = false;
                boolean beaconUpdated = false;
                try {
                    String connectingBanner = MultiTransportFailover.formatBanner(
                            "CONNECTING", activeKind, null, null, null);
                    mgr.setTransportStatus(activeKind, connectingBanner);
                    mgr.updateTransportDiagnostics(
                            activeKind,
                            "",
                            0L,
                            computeBeaconAgeMs(cfg, nowMs),
                            failoverPlanner.diagnosticsSummary(nowMs));
                    mgr.setRelayState("CONNECTING");
                    updateNotification(connectingBanner + "...");
                    String nick = cfg.deviceNickname();
                    String subslotId = cfg.subslotDeviceId();
                    RelayReconnectStateMachine.ConnectParams connectParams = reconnectState.beginConnectAttempt();
                    final long authReconnectGen = connectParams.authReconnectGen;
                    String wsUrl = buildRelayWsUrl(candidate.wsUrl, nick, subslotId, connectParams.sendReconnect);
                    URI uri = URI.create(wsUrl);
                    SSLSocketFactory sslFactory = null;
                    boolean hasExplicitSpkiPin = false;
                    if ("wss".equalsIgnoreCase(uri.getScheme())) {
                        boolean requireSealedPin = SealedConfig.SEALED_MODE
                                && MultiTransportFailover.KIND_RELAY.equals(activeKind)
                                && candidate.spkiPinSha256.isEmpty();
                        hasExplicitSpkiPin = !candidate.spkiPinSha256.isEmpty();
                        if (hasExplicitSpkiPin || requireSealedPin || MultiTransportFailover.KIND_TUNNEL.equals(activeKind)) {
                            sslFactory = MultiTransportFailover.buildPinnedSslSocketFactory(
                                    candidate.spkiPinSha256, requireSealedPin);
                        }
                    }
                    Rfc6455TlsWebSocket ws = new Rfc6455TlsWebSocket(uri, sslFactory, hasExplicitSpkiPin);
                    if (!reconnectState.onSocketCreated(self, ws)) {
                        break;
                    }
                    createdWs = ws;
                    if (MultiTransportFailover.KIND_LAN.equals(activeKind)) {
                        ws.connect(
                                Rfc6455TlsWebSocket.LAN_IP_CONNECT_TIMEOUT_MS,
                                3_000,
                                Rfc6455TlsWebSocket.HANDSHAKE_SO_TIMEOUT_MS);
                    } else {
                        ws.connect(
                                Rfc6455TlsWebSocket.WAN_IP_CONNECT_TIMEOUT_MS,
                                Rfc6455TlsWebSocket.WAN_TOTAL_CONNECT_CAP_MS,
                                Rfc6455TlsWebSocket.HANDSHAKE_SO_TIMEOUT_MS);
                    }

                    final AtomicBoolean staleClosed = new AtomicBoolean(false);
                    final AtomicBoolean sessionAuthed = new AtomicBoolean(false);
                    final AtomicReference<String> closedReasonRef = new AtomicReference<>("");
                    oemFreezeGapDetector.reset(android.os.SystemClock.elapsedRealtime());
                    pinger = heartbeatExec.scheduleWithFixedDelay(() -> {
                        if (reconnectState.isActiveSocket(self, ws)) {
                            OemFreezeGapDetector.GapResult gap = oemFreezeGapDetector.recordTick(
                                    android.os.SystemClock.elapsedRealtime());
                            if (gap.freezeDetected) {
                                mgr.recordOemFreezeDetected(gap.gapMs);
                                mgr.appendLog(
                                        AuditLogBuffer.Category.ERRORS,
                                        AuditLogBuffer.Level.WARN,
                                        ExitInfoFormatter.formatOemFreezeAuditEntry(
                                                gap.gapMs, DozeExemptionPolicy.normalizeOemLabel(Build.MANUFACTURER)));
                                if (ws.isStale(Rfc6455TlsWebSocket.STALE_IDLE_THRESHOLD_MS)) {
                                    staleClosed.set(true);
                                    ws.closeQuietly();
                                    return;
                                }
                                // Immediate socket health probe after waking from OEM cgroup freeze.
                                ws.sendPing();
                                return;
                            }
                            if (mgr.hasOemFreezeDetected() && oemFreezeGapDetector.shouldClearFreezeWarning()) {
                                mgr.clearOemFreezeDetected();
                            }
                            if (ws.isStale(Rfc6455TlsWebSocket.STALE_IDLE_THRESHOLD_MS)) {
                                staleClosed.set(true);
                                mgr.appendLog(candidate.displayLabel()
                                        + " socket stale (>55s without inbound frame/PONG); closing.");
                                ws.closeQuietly();
                                return;
                            }
                            ws.sendPing();
                        }
                    }, 20, 20, TimeUnit.SECONDS);

                    ws.readLoop(new Rfc6455TlsWebSocket.Listener() {
                        @Override
                        public void onTextMessage(String text) {
                            handleIncomingFrame(ws, secret, text, authReconnectGen, candidate, sessionAuthed);
                        }

                        @Override
                        public void onClosed(String reason) {
                            closedReasonRef.set(reason == null ? "" : reason);
                            if (isCurrentLoop(self)) {
                                String redactedReason = MultiTransportFailover.redactSensitive(reason);
                                mgr.appendLog(candidate.displayLabel() + " socket closed (" + redactedReason + ").");
                            }
                        }
                    });

                    if (isCurrentLoop(self) && cfg.isRelayEnabled()) {
                        long closeNowMs = System.currentTimeMillis();
                        String closeReason = closedReasonRef.get();
                        String closeErrKind;
                        MultiTransportFailover.FailoverPlanner.FailureOutcome outcome;
                        if (staleClosed.get()) {
                            closeErrKind = "stale socket";
                            outcome = failoverPlanner.recordFailure(
                                    candidate, closeNowMs, new SocketTimeoutException("stale websocket"));
                        } else {
                            closeErrKind = closeReason.contains("SocketTimeoutException")
                                    ? "TCP timeout"
                                    : "socket closed";
                            outcome = failoverPlanner.recordCleanClose(
                                    candidate, closeNowMs, sessionAuthed.get());
                        }
                        if (outcome.lkgDropped) {
                            cfg.clearStickyLkg();
                        }
                        if (outcome.shouldRefreshTunnelBeacon
                                || MultiTransportFailover.KIND_TUNNEL.equals(activeKind)) {
                            beaconUpdated = tryFetchCcb1Beacon(cfg, mgr, ownerHash, closeNowMs);
                            if (!isCurrentLoop(self)) break;
                        }
                        String failBanner = MultiTransportFailover.formatBanner(
                                "RECONNECTING",
                                activeKind,
                                activeKind,
                                closeErrKind,
                                nextCandidate != null ? nextCandidate.kind : null);
                        mgr.setTransportStatus(activeKind, failBanner);
                        cfg.setLastTransportBanner(failBanner);
                        mgr.setRelayState("RECONNECTING");
                        mgr.updateTransportDiagnostics(
                                activeKind,
                                closeErrKind,
                                0L,
                                computeBeaconAgeMs(cfg, closeNowMs),
                                failoverPlanner.diagnosticsSummary(closeNowMs));
                    }
                } catch (Exception e) {
                    if (isCurrentLoop(self)) {
                        long failNowMs = System.currentTimeMillis();
                        String errKind = MultiTransportFailover.classifyThrowable(e);
                        MultiTransportFailover.FailoverPlanner.FailureOutcome outcome =
                                failoverPlanner.recordFailure(candidate, failNowMs, e);
                        if (outcome.lkgDropped) {
                            cfg.clearStickyLkg();
                        }
                        if (outcome.shouldRefreshTunnelBeacon) {
                            beaconUpdated = tryFetchCcb1Beacon(cfg, mgr, ownerHash, failNowMs);
                            if (!isCurrentLoop(self)) break;
                        }
                        String failBanner = MultiTransportFailover.formatBanner(
                                "RECONNECTING",
                                activeKind,
                                activeKind,
                                errKind,
                                nextCandidate != null ? nextCandidate.kind : null);
                        mgr.setTransportStatus(activeKind, failBanner);
                        cfg.setLastTransportBanner(failBanner);
                        mgr.setRelayState("RECONNECTING");
                        mgr.appendLog(failBanner);
                        mgr.updateTransportDiagnostics(
                                activeKind,
                                errKind,
                                0L,
                                computeBeaconAgeMs(cfg, failNowMs),
                                failoverPlanner.diagnosticsSummary(failNowMs));
                    }
                } finally {
                    if (activeSocketRef == createdWs) {
                        activeSocketRef = null;
                        activeRelayDeviceIdRef = "";
                        activeRelayDeviceId = "";
                        stopStreamFramePump();
                    }
                    screenWakePolicy.onDisconnect();
                    if (pinger != null) pinger.cancel(true);
                    authedSessionMs = reconnectState.consumeAuthedSessionDurationMs(createdWs, System.nanoTime());
                    attemptSucceeded = authedSessionMs >= RelayReconnectStateMachine.STABLE_SESSION_RESET_MS;
                    Rfc6455TlsWebSocket toClose =
                            (Rfc6455TlsWebSocket) reconnectState.onLoopIterationExit(createdWs);
                    if (toClose != null) toClose.close();
                }

                if (!isCurrentLoop(self)) break;
                if (beaconUpdated) {
                    reconnectState.consumeAttemptReset();
                    attempt = 0;
                    candidateIdx = 0;
                    continue;
                }
                if (reconnectState.consumeAttemptReset()) {
                    attempt = 0;
                    candidateIdx = 0;
                } else {
                    attempt = RelayReconnectStateMachine.nextAttemptAfterSession(attempt, authedSessionMs);
                    if (attemptSucceeded) {
                        candidateIdx = 0;
                    } else if (candidates.size() > 1) {
                        candidateIdx = (candidateIdx + 1) % candidates.size();
                    }
                }
                long backoffMs = RelayReconnectStateMachine.computeReconnectBackoffMs(
                        attempt, ThreadLocalRandom.current().nextDouble());
                long waitSeconds = Math.max(1L, (backoffMs + 500L) / 1_000L);
                long sleepStartMs = System.currentTimeMillis();
                mgr.updateTransportDiagnostics(
                        activeKind,
                        mgr.lastFailureClass(),
                        sleepStartMs + backoffMs,
                        computeBeaconAgeMs(cfg, sleepStartMs),
                        failoverPlanner.diagnosticsSummary(sleepStartMs));
                if (!isCurrentLoop(self)) break;
                updateNotification("Reconnecting in " + waitSeconds + "s...");
                try {
                    Thread.sleep(backoffMs);
                } catch (InterruptedException ignored) {
                    if (!isCurrentLoop(self)) {
                        break;
                    }
                    if (reconnectState.consumeNetworkWake()) {
                        if (reconnectState.consumeAttemptReset()) {
                            attempt = 0;
                        }
                        candidateIdx = 0;
                        continue;
                    }
                    break;
                }
            }
            if (!reconnectState.onLoopExit(self)) {
                return;
            }
            mgr.setRelayState("DISCONNECTED");
        }, "chaoscontrol-wss-loop");
        loopThread.setDaemon(true);
        if (reconnectState.onLoopThreadCreated(loopThread, expectedLoopGen)) {
            loopThread.start();
        }
    }

    private void handleIncomingFrame(
            Rfc6455TlsWebSocket ws,
            String secret,
            String rawText,
            long authReconnectGen,
            MultiTransportFailover.Candidate candidate,
            AtomicBoolean sessionAuthed
    ) {
        final String activeTransportKind = candidate.kind;
        ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        try {
            JSONObject msg = new JSONObject(rawText);

            // Handle Relay v1.3.0+ informational event frames safely without touching RPC id parsing
            String event = msg.optString("event", "");
            if (!event.isEmpty()) {
                String slot = msg.optString("slot", "mobile");
                if ("device_renamed".equals(event)) {
                    String renamed = msg.optString("nickname", "").trim();
                    String eventDeviceId = msg.optString("device_id", "").trim();
                    String eventSubslot = msg.optString("subslot_device_id", "").trim();
                    String mySubslot = cfg.subslotDeviceId();
                    boolean matchesSelf = (eventDeviceId.isEmpty() || activeRelayDeviceId.isEmpty()
                                    || eventDeviceId.equals(activeRelayDeviceId))
                            && (eventSubslot.isEmpty() || mySubslot.isEmpty()
                                    || eventSubslot.equals(mySubslot));
                    if ("mobile".equals(slot) && matchesSelf && !renamed.isEmpty()) {
                        cfg.setDeviceNickname(renamed);
                        mgr.appendLog("Renamed mobile device to '" + renamed + "'.");
                    }
                } else if ("remote_disconnect".equals(event)) {
                    String eventDeviceId = msg.optString("device_id", "").trim();
                    String eventSubslot = msg.optString("subslot_device_id", "").trim();
                    String eventNick = msg.optString("nickname", "").trim().toLowerCase(Locale.ROOT);
                    String mySubslot = cfg.subslotDeviceId();
                    String myNick = cfg.deviceNickname() == null
                            ? ""
                            : cfg.deviceNickname().trim().toLowerCase(Locale.ROOT);
                    boolean matchesSelf = (eventDeviceId.isEmpty() || activeRelayDeviceId.isEmpty()
                                    || eventDeviceId.equals(activeRelayDeviceId))
                            && (eventSubslot.isEmpty() || mySubslot.isEmpty()
                                    || eventSubslot.equals(mySubslot))
                            && (eventNick.isEmpty() || myNick.isEmpty()
                                    || eventNick.equals(myNick));
                    if ("mobile".equals(slot) && matchesSelf) {
                        RelayReconnectStateMachine.DisconnectPlan plan = reconnectState.onRemoteDisconnect(ws);
                        if (plan.shouldStop) {
                            reconnectState.runIfCurrentGeneration(
                                    plan.disconnectGen, () -> cfg.setRelayEnabled(false));
                            mgr.appendLog("Disconnected from mobile device manager.");
                            closeAndInterrupt(plan.socketToClose, plan.threadToInterrupt);
                            new Handler(Looper.getMainLooper()).post(() -> {
                                if (!reconnectState.isCurrentGeneration(plan.disconnectGen)) {
                                    return;
                                }
                                ShizukuBridgeManager.get(ChaosRelayService.this).releaseBackgroundScreensNow();
                                ShizukuBridgeManager.get(ChaosRelayService.this).setRelayState("DISCONNECTED");
                                releaseWakeLock();
                                if (plan.stopStartId >= 0) {
                                    stopSelf(plan.stopStartId);
                                } else {
                                    stopSelf();
                                }
                            });
                        }
                    }
                }
                return;
            }

            String type = msg.optString("type", "");
            if ("challenge".equals(type)) {
                String nonce = msg.getString("nonce");
                String hmac = Rfc6455TlsWebSocket.computeHmacHex(secret, nonce);
                String hardwareModel = (Build.MANUFACTURER + " " + Build.MODEL).trim();
                JSONObject auth = new JSONObject()
                        .put("type", "auth")
                        .put("hmac", hmac)
                        .put("slot", "mobile")
                        .put("platform", "android")
                        .put("device", hardwareModel)
                        .put("hardware_model", hardwareModel)
                        .put("nickname", cfg.deviceNickname())
                        .put("sdk", Build.VERSION.SDK_INT)
                        .put("protocol", SealedConfig.SEALED_MODE ? 3 : 1)
                        .put("sealed", SealedConfig.SEALED_MODE);
                String authSubslot = cfg.subslotDeviceId();
                if (!authSubslot.isEmpty()) {
                    auth.put("subslot_device_id", authSubslot);
                }
                ws.sendText(auth.toString());
            } else if ("authed".equals(type)) {
                sessionAuthed.set(true);
                reconnectState.onAuthed(ws, authReconnectGen);
                String serverNick = msg.optString("nickname", "").trim();
                String serverDeviceId = msg.optString("device_id", "").trim();
                if (!serverDeviceId.isEmpty()) {
                    activeRelayDeviceId = serverDeviceId;
                    activeRelayDeviceIdRef = serverDeviceId;
                }
                if (!serverNick.isEmpty() && !serverNick.equals(cfg.deviceNickname())) {
                    cfg.setDeviceNickname(serverNick);
                }
                String hardwareModel = (Build.MANUFACTURER + " " + Build.MODEL).trim();
                String canonicalDeviceId = deriveCanonicalMobileDeviceId(cfg.deviceSpkiSha256());
                android.content.pm.PackageInfo helloPkg = resolveAppPackageInfo();
                JSONObject hello = new JSONObject()
                        .put("type", "device_hello")
                        .put("slot", "mobile")
                        .put("nickname", cfg.deviceNickname())
                        .put("platform", "android")
                        .put("device", hardwareModel)
                        .put("hardware_model", hardwareModel)
                        .put("app_version", extractAppVersionName(helloPkg))
                        .put("app_version_code", extractAppVersionCode(helloPkg));
                if (!canonicalDeviceId.isEmpty()) {
                    hello.put("device_id", canonicalDeviceId);
                }
                String helloSubslot = cfg.subslotDeviceId();
                if (!helloSubslot.isEmpty()) {
                    hello.put("subslot_device_id", helloSubslot);
                }
                ws.sendText(hello.toString());

                activeSocketRef = ws;
                long authedNowMs = System.currentTimeMillis();
                failoverPlanner.recordSuccess(candidate, authedNowMs);
                cfg.setStickyLkg(candidate.kind, candidate.wsUrl, authedNowMs);
                String connectedBanner = MultiTransportFailover.formatBanner(
                        "CONNECTED", activeTransportKind, null, null, null);
                mgr.setTransportStatus(activeTransportKind, connectedBanner);
                mgr.updateTransportDiagnostics(
                        activeTransportKind,
                        "",
                        0L,
                        computeBeaconAgeMs(cfg, authedNowMs),
                        failoverPlanner.diagnosticsSummary(authedNowMs));
                cfg.setLastTransportBanner(connectedBanner);
                mgr.setRelayState("CONNECTED");
                mgr.appendLog(connectedBanner + " (TLS + HMAC-SHA256"
                        + (SealedConfig.SEALED_MODE ? " + Sealed E2EE v3" : "") + ").");
                updateNotification(connectedBanner + " (" + cfg.deviceNickname() + ")");
                requestPeerStreamCertIfNeeded(this, "");
            } else if ("stream.cert_response".equals(type)) {
                boolean certOk = msg.optBoolean("ok", false);
                JSONObject cert = msg.optJSONObject("peer_stream_cert");
                boolean verified = false;
                if (certOk && cert != null) {
                    try {
                        KeyPair kp = getOrCreateDeviceStreamKeyPair();
                        verified = isPeerStreamCertValidForKey(
                                this, cert, kp.getPublic().getEncoded(), System.currentTimeMillis());
                        if (verified) {
                            storePeerStreamCert(this, cert);
                            mgr.appendLog("Provisioned verified PeerStreamCapabilityCert.");
                        } else {
                            mgr.appendLog("Rejected unverified PeerStreamCapabilityCert response.");
                        }
                    } catch (Throwable certErr) {
                        Log.w(LOG_TAG, "Failed verifying stream.cert_response: "
                                + certErr.getClass().getSimpleName());
                        mgr.appendLog(
                                AuditLogBuffer.Category.SECURITY,
                                AuditLogBuffer.Level.ERROR,
                                "Stream cert verification failed: "
                                        + MultiTransportFailover.redactSensitive(
                                                AuditLogBuffer.formatRedactedThrowable(certErr)));
                    }
                } else {
                    String errCode = msg.optString("error_code", "STREAM_CERT_REJECTED");
                    mgr.appendLog("Stream cert provisioning failed (" + errCode + ").");
                }
                StreamListener listener = activeStreamListener;
                if (listener != null) {
                    if (certOk && verified) {
                        JSONObject okMsg = new JSONObject(msg.toString())
                                .put("cert_verified", true);
                        listener.onStreamMessage(okMsg);
                    } else if (certOk) {
                        clearStoredPeerStreamCert(this);
                        JSONObject failMsg = new JSONObject()
                                .put("type", "stream.cert_response")
                                .put("request_id", msg.optString("request_id", ""))
                                .put("ok", false)
                                .put("cert_verified", false)
                                .put("error_code", "STREAM_CERT_VERIFY_FAILED")
                                .put("error", "Received stream certificate failed owner signature or key check");
                        listener.onStreamMessage(failMsg);
                    } else {
                        listener.onStreamMessage(msg);
                    }
                }
            } else if ("file.response".equals(type)) {
                StreamListener listener = activeStreamListener;
                if (listener != null) {
                    listener.onStreamMessage(msg);
                }
            } else if ("error".equals(type)) {
                mgr.appendLog("Relay error: " + msg.optString("error"));
            } else if ("stream.start".equals(type) || "stream.stop".equals(type)
                    || "stream.frame".equals(type) || "stream.input".equals(type)
                    || "stream.status".equals(type)) {
                StreamListener listener = activeStreamListener;
                if (listener != null) {
                    listener.onStreamMessage(msg);
                }
                // Never echo stream.frame or stream.status back to the relay; only handle host control
                // commands targeted explicitly at this device, authenticated via ChaosEnvelopeVerifier.
                if ("stream.start".equals(type) || "stream.stop".equals(type) || "stream.input".equals(type)) {
                    String localNick = cfg.deviceNickname();
                    String localSpki = cfg.deviceSpkiSha256();
                    String hostTarget = msg.optString("host_device_id", "").trim();
                    if (hostTarget.isEmpty()) {
                        hostTarget = msg.optString("dst_device_id", "").trim();
                    }
                    boolean targetedAtSelf = OwnerPolicy.isStreamHostTargetedAtSelf(
                            hostTarget, localNick, localSpki, activeRelayDeviceId);
                    if (targetedAtSelf) {
                        final JSONObject streamMsg = msg;
                        final String replyHostTarget = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(
                                hostTarget, localNick);
                        final String replySrcId = ChaosEnvelopeVerifier.resolveCanonicalStreamTargetHost(
                                activeRelayDeviceId, localNick);
                        final String rawScreen = streamMsg.optString("screen", "").trim();
                        final String rawSurface = streamMsg.optString("execution_surface", "").trim();
                        final Object rawDispObj = streamMsg.opt("display_id");
                        final String rawDispStr = rawDispObj == null ? "" : String.valueOf(rawDispObj).trim();
                        final boolean implicitDisplay0Main = rawScreen.isEmpty()
                                && rawSurface.isEmpty()
                                && ("display-0".equalsIgnoreCase(rawDispStr) || "0".equals(rawDispStr))
                                && cfg.allowMainDisplay();
                        final String effectiveScreen = implicitDisplay0Main
                                ? "main"
                                : (rawScreen.isEmpty() ? "background" : rawScreen);
                        final int parsedDisplayId = OwnerPolicy.parseStreamDisplayIdForAndroidHost(
                                rawDispObj,
                                effectiveScreen,
                                rawSurface);
                        rpcPool.execute(() -> {
                            final String viewerSrcId = streamMsg.optString("src_device_id", "");
                            try {
                                if ("stream.start".equals(type) || "stream.stop".equals(type)) {
                                    mgr.appendLog(
                                            AuditLogBuffer.Category.RPC,
                                            AuditLogBuffer.Level.INFO,
                                            "Incoming " + type + " from "
                                                    + MultiTransportFailover.redactSensitive(viewerSrcId)
                                                    + " -> " + replyHostTarget
                                                    + (parsedDisplayId >= 0 ? (" (display-" + parsedDisplayId + ")") : " (bg)")
                                                    + ".");
                                }
                                JSONObject res;
                                JSONObject cleanStreamMsg = new JSONObject(streamMsg.toString());
                                stripUntrustedOriginFlags(cleanStreamMsg);
                                cleanStreamMsg.put("remote_origin", true);
                                cleanStreamMsg.put("screen", effectiveScreen);
                                if (parsedDisplayId >= 0) {
                                    cleanStreamMsg.put("display_id", parsedDisplayId);
                                } else {
                                    cleanStreamMsg.remove("display_id");
                                }
                                JSONObject peerCert = cleanStreamMsg.optJSONObject("peer_stream_cert");
                                JSONObject streamPop = cleanStreamMsg.optJSONObject("stream_pop");
                                JSONObject incomingKex = "stream.start".equals(type)
                                        ? cleanStreamMsg.optJSONObject("e2ee_kex")
                                        : null;
                                StreamE2eeKeyExchange.HostExchangeResult kexRes = null;
                                StreamE2eeKeyExchange.SessionKey negotiatedE2eeSession = null;
                                boolean sessionTransferredToPump = false;
                                try {
                                    if (peerCert != null || streamPop != null) {
                                        String verifiedViewerSha = ChaosEnvelopeVerifier.verifyPeerStreamAuth(
                                                peerCert,
                                                streamPop,
                                                resolvePinnedOwnerSpkiB64(),
                                                type,
                                                replyHostTarget,
                                                cfg.revokedSpkis(),
                                                cfg.minStreamCertEpoch(),
                                                System.currentTimeMillis());
                                        if (incomingKex != null) {
                                            String viewerSpkiB64 = streamPop != null
                                                    ? streamPop.optString("viewer_device_spki_b64", "").trim()
                                                    : "";
                                            if (viewerSpkiB64.isEmpty()) {
                                                throw new SecurityException(
                                                        "KEX_VIEWER_AUTH_REQUIRED: e2ee_kex requires verified viewer_device_spki_b64");
                                            }
                                            byte[] verifiedViewerSpkiDer = java.util.Base64.getDecoder().decode(viewerSpkiB64);
                                            KeyPair hostKp = getOrCreateDeviceStreamKeyPair();
                                            JSONObject hostCert = getStoredPeerStreamCert(ChaosRelayService.this);
                                            boolean hostCertValid = hostCert != null
                                                    && isPeerStreamCertValidForKey(
                                                            ChaosRelayService.this,
                                                            hostCert,
                                                            hostKp.getPublic().getEncoded(),
                                                            System.currentTimeMillis())
                                                    && certMatchesEnrolledDeviceSpki(ChaosRelayService.this, hostCert);
                                            if (!hostCertValid) {
                                                requestPeerStreamCertIfNeeded(ChaosRelayService.this, "");
                                                throw new SecurityException(
                                                        "HOST_CERT_UNAVAILABLE: host owner-signed stream certificate not yet provisioned; retry");
                                            }
                                            kexRes = StreamE2eeKeyExchange.acceptOffer(
                                                    incomingKex,
                                                    hostKp,
                                                    hostCert,
                                                    verifiedViewerSpkiDer,
                                                    replyHostTarget,
                                                    STREAM_NONCE_RNG);
                                            negotiatedE2eeSession = kexRes.sessionKey;
                                        }
                                        cleanStreamMsg.put("peer_stream_viewer_spki_sha256", verifiedViewerSha);
                                        JSONObject verifiedReq = new JSONObject(cleanStreamMsg.toString());
                                        verifiedReq.put("cmd", type);
                                        verifiedReq.put("peer_stream_auth_verified", true);
                                        verifiedReq.put("peer_stream_viewer_spki_sha256", verifiedViewerSha);
                                        verifiedReq.put("owner_allow_main_display", cfg.allowMainDisplay());
                                        verifiedReq.put("owner_paused", cfg.isPaused());
                                        verifiedReq.put("owner_blocked_packages", new JSONArray(cfg.blockedPackages()));
                                        res = mgr.executeRpc(verifiedReq);
                                    } else {
                                        if (incomingKex != null) {
                                            throw new SecurityException(
                                                    "KEX_VIEWER_AUTH_REQUIRED: e2ee_kex requires verified peer_stream_cert + stream_pop");
                                        }
                                        if ("stream.stop".equals(type)
                                                && cleanStreamMsg.optBoolean("takeover", false)
                                                && !cleanStreamMsg.has("chaos_envelope_v3")
                                                && !cleanStreamMsg.has("chaos_envelope_v2")
                                                && cleanStreamMsg.optJSONObject("campaign_lease") == null) {
                                            throw new SecurityException(
                                                    "ERR_TAKEOVER_UNAUTHORIZED: unauthenticated remote stream.stop takeover rejected");
                                        }
                                        JSONObject payloadToVerify = cleanStreamMsg.has("chaos_envelope_v3")
                                                ? cleanStreamMsg
                                                : new JSONObject(cleanStreamMsg.toString()).put("cmd", type);
                                        res = dispatchAuthenticatedPayload(mgr, payloadToVerify);
                                    }
                                    if ("stream.start".equals(type)
                                            && kexRes != null
                                            && res != null
                                            && res.optBoolean("ok", false)) {
                                        res.put("e2ee_kex_response", kexRes.responseJson);
                                        res.put("e2ee_key_mode", StreamE2eeKeyExchange.KEX_SUITE);
                                    }
                                    JSONObject reply = new JSONObject()
                                            .put("type", "stream.status")
                                            .put("src_device_id", replyHostTarget)
                                            .put("dst_device_id", viewerSrcId)
                                            .put("host_device_id", replyHostTarget)
                                            .put("payload", res);
                                    if ("stream.start".equals(type)
                                            && res != null
                                            && res.optBoolean("ok", false)
                                            && streamMsg.optBoolean("viewer_visible", true)) {
                                        // Hold streamPumpLock across status enqueue + pump swap so concurrent
                                        // stream.start RPCs cannot invert stream.status vs ephemeral frame key order.
                                        synchronized (streamPumpLock) {
                                            sendStreamMessageAsync(reply);
                                            screenWakePolicy.onSessionStart(
                                                    "stream.start",
                                                    cfg.keepScreenAwakeDuringSession(),
                                                    cfg.wakeScreenForSession(),
                                                    System.currentTimeMillis(),
                                                    ScreenWakeHoldPolicy.DEFAULT_MAX_HOLD_MS);
                                            int negotiatedFps = res.optInt("target_fps", streamMsg.optInt("requested_fps", 30));
                                            startStreamFramePump(
                                                    mgr,
                                                    cfg,
                                                    replySrcId,
                                                    viewerSrcId,
                                                    replyHostTarget,
                                                    Math.max(1, negotiatedFps),
                                                    effectiveScreen,
                                                    parsedDisplayId,
                                                    streamMsg.optInt("max_width", 720),
                                                    streamMsg.optInt("quality", 65),
                                                    negotiatedE2eeSession);
                                            sessionTransferredToPump = true;
                                        }
                                    } else {
                                        sendStreamMessageAsync(reply);
                                        if ("stream.stop".equals(type)
                                                && res != null
                                                && res.optBoolean("ok", false)
                                                && ("IDLE_LINK_REST".equals(res.optString("state", ""))
                                                    || streamMsg.optBoolean("takeover", false))) {
                                            stopStreamFramePump();
                                            screenWakePolicy.onSessionEnd("stream.stop");
                                        }
                                    }
                                } finally {
                                    if (negotiatedE2eeSession != null && !sessionTransferredToPump) {
                                        negotiatedE2eeSession.destroy();
                                    }
                                }
                            } catch (Throwable t) {
                                String errMsg = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
                                Log.w(LOG_TAG, "Stream control " + type + " failed: " + errMsg);
                                mgr.appendLog(
                                        AuditLogBuffer.Category.ERRORS,
                                        AuditLogBuffer.Level.ERROR,
                                        "Stream control " + type + " failed: "
                                                + MultiTransportFailover.redactSensitive(
                                                        AuditLogBuffer.formatRedactedThrowable(t)));
                                try {
                                    JSONObject errPayload = new JSONObject()
                                            .put("ok", false)
                                            .put("cmd", type)
                                            .put("target_fps", 0)
                                            .put("state", "CAPTURE_ERROR")
                                            .put("error_code", errMsg.contains(":") ? errMsg.substring(0, errMsg.indexOf(':')).trim() : "STREAM_AUTH_ERROR")
                                            .put("error", MultiTransportFailover.redactSensitive(errMsg));
                                    JSONObject reply = new JSONObject()
                                            .put("type", "stream.status")
                                            .put("src_device_id", replyHostTarget)
                                            .put("dst_device_id", viewerSrcId)
                                            .put("host_device_id", replyHostTarget)
                                            .put("payload", errPayload);
                                    sendStreamMessageAsync(reply);
                                } catch (Exception replyErr) {
                                    Log.w(LOG_TAG, "Failed sending stream.status error: " + replyErr.getClass().getSimpleName());
                                    mgr.appendLog(
                                            AuditLogBuffer.Category.ERRORS,
                                            AuditLogBuffer.Level.ERROR,
                                            "Stream error reply failed: "
                                                    + MultiTransportFailover.redactSensitive(
                                                            AuditLogBuffer.formatRedactedThrowable(replyErr)));
                                }
                            }
                        });
                    }
                }
            } else if ("rpc".equals(type)) {
                final String reqId = msg.getString("id");
                final JSONObject payload = msg.getJSONObject("payload");
                rpcPool.execute(() -> {
                    JSONObject res = dispatchAuthenticatedPayload(mgr, payload);
                    try {
                        JSONObject env = new JSONObject()
                                .put("type", "rpc_result")
                                .put("id", reqId)
                                .put("result", res);
                        ws.sendText(env.toString());
                    } catch (Exception e) {
                        mgr.appendLog("Failed sending rpc_result: " + e.getMessage());
                    }
                });
            }
        } catch (Exception e) {
            mgr.appendLog("Frame parse error: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private JSONObject dispatchAuthenticatedPayload(ShizukuBridgeManager mgr, JSONObject payload) {
        try {
            ChaosConfigStore cfg = ChaosConfigStore.get(this);
            JSONObject envV3 = payload.has("chaos_envelope_v3")
                    ? payload.optJSONObject("chaos_envelope_v3")
                    : (ChaosEnvelopeVerifier.isChaosEnvelopeV3(payload) ? payload : null);
            JSONObject envV2 = (envV3 == null)
                    ? (payload.has("chaos_envelope_v2")
                            ? payload.optJSONObject("chaos_envelope_v2")
                            : (ChaosEnvelopeVerifier.isChaosEnvelopeV2(payload) ? payload : null))
                    : null;

            if (SealedConfig.SEALED_MODE && envV3 == null && envV2 == null) {
                if ("stop_bg".equals(payload.optString("cmd", ""))) {
                    try {
                        return mgr.executeRpc(new JSONObject().put("cmd", "stop_bg"));
                    } finally {
                        screenWakePolicy.onSessionEnd("stop_bg");
                    }
                }
                mgr.appendLog("BLOCKED unencrypted RPC in SEALED_MODE.");
                return new JSONObject()
                        .put("ok", false)
                        .put("error", "SEALED_MODE requires a signed ChaosEnvelope v2/v3 payload.");
            }

            if (envV3 != null) {
                byte[] e2eeKey = cfg.e2eeKeyBytesOrNull();
                JSONObject envLease = envV3.optJSONObject("campaign_lease");
                boolean v3Preauth = envV3.optBoolean("batch_preauthorized", false)
                        || envLease != null;
                JSONObject innerTask = envelopeVerifier.verifyAndOpenV3(
                        envV3,
                        e2eeKey,
                        cfg.deviceNickname(),
                        cfg.deviceSpkiSha256(),
                        System.currentTimeMillis()
                );
                if (innerTask.has("steps") || innerTask.has("item_groups") || innerTask.has("waves")) {
                    return executeVerifiedBatchSteps(mgr, innerTask, v3Preauth);
                }
                if (!v3Preauth && ChaosEnvelopeVerifier.hasAnyMutatingJson(innerTask)) {
                    throw new SecurityException("UNLEASED_MUTATION_FORBIDDEN: unleased v3 mutating RPC");
                }
                if (envLease != null) {
                    innerTask.put("campaign_lease", new JSONObject(envLease.toString()));
                }
                return executeSingleNormalizedRpc(mgr, innerTask);
            }

            if (envV2 != null) {
                byte[] e2eeKey = cfg.e2eeKeyBytesOrNull();
                JSONObject innerTask = envelopeVerifier.openAndVerify(
                        envV2, e2eeKey, cfg.deviceNickname(), System.currentTimeMillis());
                if (ChaosEnvelopeVerifier.hasAnyMutatingJson(innerTask)) {
                    throw new SecurityException(
                            "UNLEASED_MUTATION_FORBIDDEN: ChaosEnvelope v2 cannot carry unleased mutations");
                }
                if (innerTask.has("steps")) {
                    return executeVerifiedBatchSteps(mgr, innerTask, false);
                }
                return executeSingleNormalizedRpc(mgr, innerTask);
            }

            Object parsedUnsealed = ShaftMcpMobileAdapter.MiniJson.parse(payload.toString());
            java.util.Map<String, Object> unsealedMap = (parsedUnsealed instanceof java.util.Map)
                    ? (java.util.Map<String, Object>) parsedUnsealed
                    : java.util.Collections.emptyMap();
            if ("INVESTIGATE".equalsIgnoreCase(payload.optString("phase", ""))) {
                ChaosEnvelopeVerifier.verifyReadOnlyInvestigationSteps(unsealedMap);
            }
            if (ChaosEnvelopeVerifier.hasAnyMutatingJson(payload)) {
                Object rawLease = unsealedMap.get("campaign_lease");
                if (!(rawLease instanceof java.util.Map)) {
                    throw new SecurityException("UNLEASED_MUTATION_FORBIDDEN: mutating RPC requires CampaignApprovalLease");
                }
                java.util.Map<String, Object> stepOnly = new java.util.LinkedHashMap<>(unsealedMap);
                stepOnly.remove("campaign_lease");
                stepOnly.remove("phase");
                String stepDigest = ChaosEnvelopeVerifier.computeCanonicalStepsSha256(
                        java.util.Collections.singletonMap("steps", java.util.Collections.singletonList(stepOnly)));
                envelopeVerifier.verifyCampaignLeaseOnly(
                        (java.util.Map<String, Object>) rawLease,
                        stepDigest,
                        System.currentTimeMillis());
            }
            ChaosEnvelopeVerifier.validateAllowlistedCommands(payload);
            return executeSingleNormalizedRpc(mgr, payload);
        } catch (Throwable t) {
            mgr.appendLog("Envelope/RPC security rejection: " + t.getMessage());
            try {
                JSONObject err = new JSONObject().put("ok", false).put("error", t.getMessage());
                String msg = t.getMessage();
                if (msg != null && msg.startsWith("EXCLUDE_PACKAGES_INVALID")) {
                    err.put("error_code", "EXCLUDE_PACKAGES_INVALID");
                } else if (msg != null && msg.startsWith("MISSING_FIELD")) {
                    err.put("error_code", "MISSING_FIELD");
                    if (msg.contains("'keycode'")) {
                        err.put("missing_field", "keycode");
                    }
                }
                return err;
            } catch (Exception ignored) {
                return new JSONObject();
            }
        }
    }

    private static void stripUntrustedOriginFlags(JSONObject obj) {
        if (obj == null) {
            return;
        }
        obj.remove("local_host_origin");
        obj.remove("peer_stream_auth_verified");
        obj.remove("peer_stream_viewer_spki_sha256");
    }

    private JSONObject executeSingleNormalizedRpc(ShizukuBridgeManager mgr, JSONObject stepObj) throws Exception {
        long t0 = System.nanoTime();
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        JSONObject sanitizedStep = new JSONObject(stepObj.toString());
        stripUntrustedOriginFlags(sanitizedStep);
        sanitizedStep.put("remote_origin", true);
        validateTaskEpochIfPresent(mgr, sanitizedStep);
        JSONObject normalized = new JSONObject(ShaftMcpMobileAdapter.normalizeStepJson(sanitizedStep.toString()));
        stripUntrustedOriginFlags(normalized);
        normalized.put("remote_origin", true);
        String cmd = normalized.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
        String surface = normalized.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
        boolean isTeardown = ShizukuBridgeManager.isTeardownCmd(cmd, surface);
        OwnerPolicy policy = mgr.buildOwnerPolicy();
        boolean paused = cfg.isPaused();
        normalized = applyOwnerPolicyToStep(normalized, policy, paused, cfg.allowMainDisplay());
        String effCmd = OwnerPolicy.resolvePolicyCommand(cmd, normalized.optString("keycode", ""));
        String targetPkg = normalized.optString("package", "").trim();
        boolean isDeeplinkWithoutExplicitPkg = ("deeplink".equals(effCmd) || "app.deeplink".equals(effCmd))
                && targetPkg.isEmpty();
        if (!isTeardown && !"ping".equals(effCmd) && !"stop_bg".equals(effCmd) && !"session.close".equals(effCmd)) {
            OwnerPolicy.Decision preDec = policy.evaluateStep(
                    effCmd, targetPkg, null, paused);
            if (!preDec.allowed && ("OWNER_PAUSED".equals(preDec.errorCode)
                    || ("BLOCKED_APP_TARGET".equals(preDec.errorCode) && !isDeeplinkWithoutExplicitPkg)
                    || "INVALID_COMMAND".equals(preDec.errorCode))) {
                long ms = Math.max(0L, (System.nanoTime() - t0) / 1_000_000L);
                mgr.commandTrace().record(cmd, false, preDec.errorCode, ms, System.currentTimeMillis());
                return new JSONObject()
                        .put("ok", false)
                        .put("error_code", preDec.errorCode)
                        .put("error", preDec.reason);
            }
        }
        long entryEpoch = mgr.currentGenerationEpoch();
        long nowMs = System.currentTimeMillis();
        boolean keepAwakeEnabled = cfg.keepScreenAwakeDuringSession();
        boolean wakeIfAsleepEnabled = cfg.wakeScreenForSession();
        boolean isZeroWakeRead = "ping".equals(cmd) || "device.capabilities".equals(cmd) || "device.guide".equals(cmd);
        if ("start_bg".equals(cmd)) {
            screenWakePolicy.onSessionStart("start_bg", keepAwakeEnabled, wakeIfAsleepEnabled, nowMs, ScreenWakeHoldPolicy.DEFAULT_MAX_HOLD_MS);
        } else if (!isTeardown && !isZeroWakeRead) {
            if (!screenWakePolicy.onSessionActivity(keepAwakeEnabled, nowMs, ScreenWakeHoldPolicy.DEFAULT_MAX_HOLD_MS)
                    && wakeIfAsleepEnabled) {
                screenWakePolicy.onSessionStart("rpc:" + cmd, keepAwakeEnabled, true, nowMs, ScreenWakeHoldPolicy.DEFAULT_MAX_HOLD_MS);
            }
        }
        if ("device.capabilities".equals(cmd)) {
            normalized.put("keep_screen_awake_during_session", keepAwakeEnabled);
            normalized.put("wake_screen_for_active_session_and_restore", wakeIfAsleepEnabled);
            normalized.put("woke_display_for_session", screenWakePolicy.wokeDisplayForSession());
            normalized.put("screen_wake_hold_active", screenWakePolicy.isHoldActive(nowMs));
        }
        JSONObject rawRes = null;
        try {
            rawRes = mgr.executeRpc(normalized);
        } finally {
            if (isTeardown || "stop_bg".equals(cmd)
                    || (!"start_bg".equals(cmd) && screenWakePolicy.wokeDisplayForSession())
                    || ("start_bg".equals(cmd) && (rawRes == null || !rawRes.optBoolean("ok", false)))) {
                screenWakePolicy.onSessionEnd("stop_bg");
            }
        }
        if (!isTeardown && mgr.isBatchCancelled(entryEpoch)) {
            ensureStopBgSafe(mgr);
        }
        if ("device.capabilities".equals(cmd)) {
            JSONObject caps = rawRes.optJSONObject("capabilities");
            if (caps != null) {
                android.content.pm.PackageInfo capPkg = resolveAppPackageInfo();
                caps.put("app_version", extractAppVersionName(capPkg));
                caps.put("app_version_code", extractAppVersionCode(capPkg));
                caps.put("keep_screen_awake_during_session", cfg.keepScreenAwakeDuringSession());
                caps.put("wake_screen_for_active_session_and_restore", cfg.wakeScreenForSession());
                caps.put("woke_display_for_session", screenWakePolicy.wokeDisplayForSession());
                caps.put("screen_wake_hold_active", screenWakePolicy.isHoldActive(System.currentTimeMillis()));
            }
        }
        if ("tree".equals(cmd) || "ui.observe_state".equals(cmd)) {
            return new JSONObject(ShaftMcpMobileAdapter.redactSensitiveNodes(rawRes.toString()));
        }
        return rawRes;
    }

    private android.content.pm.PackageInfo resolveAppPackageInfo() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String extractAppVersionName(android.content.pm.PackageInfo pkgInfo) {
        if (pkgInfo != null && pkgInfo.versionName != null && !pkgInfo.versionName.trim().isEmpty()) {
            return pkgInfo.versionName.trim();
        }
        return "unknown";
    }

    private static long extractAppVersionCode(android.content.pm.PackageInfo pkgInfo) {
        return pkgInfo != null ? Math.max(0L, pkgInfo.getLongVersionCode()) : 0L;
    }

    private static JSONObject applyOwnerPolicyToStep(
            JSONObject step,
            OwnerPolicy policy,
            boolean paused,
            boolean localAllowMain
    ) throws Exception {
        java.util.List<String> remoteExclude = new java.util.ArrayList<>();
        if (step.has("exclude_packages") && !step.isNull("exclude_packages")) {
            Object rawExclude = step.opt("exclude_packages");
            if (!(rawExclude instanceof JSONArray)) {
                throw new IllegalArgumentException(
                        "EXCLUDE_PACKAGES_INVALID: exclude_packages must be a JSON array of non-blank strings");
            }
            JSONArray arr = (JSONArray) rawExclude;
            for (int i = 0; i < arr.length(); i++) {
                if (arr.isNull(i) || !(arr.opt(i) instanceof String)) {
                    throw new IllegalArgumentException(
                            "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] must be a non-blank string");
                }
                String rawItem = (String) arr.opt(i);
                if (rawItem.trim().isEmpty()) {
                    throw new IllegalArgumentException(
                            "EXCLUDE_PACKAGES_INVALID: exclude_packages[" + i + "] must not be blank");
                }
                remoteExclude.add(rawItem);
            }
        }
        java.util.Set<String> mergedExclude = OwnerPolicy.mergeExcludePackages(remoteExclude, policy.blockedPackages());
        if (!mergedExclude.isEmpty()) {
            step.put("exclude_packages", new JSONArray(mergedExclude));
        }
        boolean remoteWantsMain = "main".equalsIgnoreCase(step.optString("screen", "background").trim())
                || "foreground".equalsIgnoreCase(step.optString("execution_surface", "").trim())
                || step.optInt("display_id", -1) == 0;
        boolean effectiveAllowMain = policy.effectiveAllowMainDisplay(localAllowMain);
        if (remoteWantsMain && !effectiveAllowMain) {
            step.put("owner_allow_main_display", false);
        } else {
            step.put("owner_allow_main_display", effectiveAllowMain);
        }
        step.remove("local_host_origin");
        step.remove("peer_stream_auth_verified");
        step.remove("peer_stream_viewer_spki_sha256");
        step.put("remote_origin", true);
        step.put("owner_paused", paused);
        step.put("owner_blocked_packages", new JSONArray(policy.blockedPackages()));
        return step;
    }

    @SuppressWarnings("unchecked")
    private JSONObject executeVerifiedBatchSteps(
            ShizukuBridgeManager mgr,
            JSONObject taskObj,
            boolean v3Preauthorized
    ) throws Exception {
        boolean stopBg = taskObj.optBoolean("stop_bg_on_complete", true);
        if (taskObj.has("waves")) {
            return new JSONObject()
                    .put("ok", false)
                    .put("error_code", "UNSUPPORTED_CONTAINER")
                    .put("error", "waves[] execution requires per-wave dispatch; send item_groups[] or steps[].");
        }
        Long requiredEpoch = extractStrictEpochIfPresent(taskObj);
        // Pre-validate container type, all epochs, and mutation leases before clearing userStopRequested.
        java.util.List<java.util.Map<String, Object>> prevalidatedGroups = null;
        JSONArray prevalidatedRawSteps = null;
        java.util.List<JSONObject> prevalidatedSteps = null;
        if (taskObj.has("item_groups")) {
            Object parsedTask = ShaftMcpMobileAdapter.MiniJson.parse(taskObj.toString());
            if (!(parsedTask instanceof java.util.Map)) {
                throw new IllegalArgumentException("INVALID_ITEM_GROUPS: batch payload must be a JSON object");
            }
            java.util.Map<String, Object> taskMap = (java.util.Map<String, Object>) parsedTask;
            Object rawGroups = taskMap.get("item_groups");
            if (!(rawGroups instanceof java.util.List)) {
                throw new IllegalArgumentException("INVALID_ITEM_GROUPS: item_groups must be a JSON array");
            }
            java.util.List<?> rawGroupList = (java.util.List<?>) rawGroups;
            prevalidatedGroups = new java.util.ArrayList<>(rawGroupList.size());
            for (Object item : rawGroupList) {
                if (!(item instanceof java.util.Map)) {
                    throw new IllegalArgumentException("INVALID_ITEM_GROUPS: each item_group must be a JSON object");
                }
                java.util.Map<String, Object> grp = (java.util.Map<String, Object>) item;
                validateGroupMapEpochs(mgr, grp);
                prevalidatedGroups.add(grp);
            }
        } else {
            prevalidatedRawSteps = taskObj.getJSONArray("steps");
            prevalidatedSteps = new java.util.ArrayList<>(prevalidatedRawSteps.length());
            for (int i = 0; i < prevalidatedRawSteps.length(); i++) {
                JSONObject rawStep = prevalidatedRawSteps.getJSONObject(i);
                validateTaskEpochIfPresent(mgr, rawStep);
                JSONObject step = new JSONObject(ShaftMcpMobileAdapter.normalizeStepJson(rawStep.toString()));
                if (!v3Preauthorized && ChaosEnvelopeVerifier.hasAnyMutatingJson(step)) {
                    throw new SecurityException("UNLEASED_MUTATION_FORBIDDEN: unleased mutating step at index " + i);
                }
                prevalidatedSteps.add(step);
            }
        }

        final long startEpoch = mgr.beginBatchGeneration(requiredEpoch);
        boolean batchCompletedNormally = false;
        ChaosConfigStore batchCfg = ChaosConfigStore.get(this);
        boolean batchHasMutatingOrSessionStart;
        if (prevalidatedGroups != null) {
            boolean groupMut = ChaosEnvelopeVerifier.hasAnyMutatingJson(taskObj);
            if (!groupMut) {
                for (java.util.Map<String, Object> grp : prevalidatedGroups) {
                    if (mapListHasSessionStart(grp.get("steps"))
                            || mapListHasSessionStart(grp.get("recovery_nav"))) {
                        groupMut = true;
                        break;
                    }
                }
            }
            batchHasMutatingOrSessionStart = groupMut;
        } else {
            boolean stepMut = false;
            for (JSONObject step : prevalidatedSteps) {
                String sc = step.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
                if ("start_bg".equals(sc) || "session.open".equals(sc)
                        || "app.launch".equals(sc) || "launch".equals(sc)
                        || "app.deeplink".equals(sc) || "deeplink".equals(sc)
                        || "screenshot".equals(sc) || "ui.screenshot".equals(sc)
                        || ChaosEnvelopeVerifier.hasAnyMutatingJson(step)) {
                    stepMut = true;
                    break;
                }
            }
            batchHasMutatingOrSessionStart = stepMut;
        }
        boolean acquireBatchHold = ScreenWakeHoldPolicy.shouldAcquireBatchWakeHold(
                batchHasMutatingOrSessionStart);
        long batchNowMs = System.currentTimeMillis();
        if (acquireBatchHold) {
            screenWakePolicy.onSessionStart(
                    "batch",
                    batchCfg.keepScreenAwakeDuringSession(),
                    batchCfg.wakeScreenForSession(),
                    batchNowMs,
                    ScreenWakeHoldPolicy.DEFAULT_MAX_HOLD_MS);
        } else {
            screenWakePolicy.onSessionActivity(
                    batchCfg.keepScreenAwakeDuringSession(),
                    batchNowMs,
                    ScreenWakeHoldPolicy.DEFAULT_MAX_HOLD_MS);
        }
        try {
            mgr.beginBatchLease();
            if (prevalidatedGroups != null) {
                final JSONArray groupStepResults = new JSONArray();
                final AtomicBoolean stopBgVerifiedRef = new AtomicBoolean(false);
                try {
                    java.util.Map<String, Object> campRep = ShaftMcpMobileAdapter.executeItemGroups(
                            prevalidatedGroups,
                            stepMap -> {
                                if (mgr.isBatchCancelled(startEpoch)) {
                                    throw new SecurityException("USER_STOPPED_GUIDE: batch cancelled by user Stop Guide tap");
                                }
                JSONObject stepJson = applyOwnerPolicyToStep(
                        new JSONObject(ShaftMcpMobileAdapter.MiniJson.stringify(stepMap, false)),
                        mgr.buildOwnerPolicy(),
                        ChaosConfigStore.get(this).isPaused(),
                        ChaosConfigStore.get(this).allowMainDisplay());
                validateTaskEpochIfPresent(mgr, stepJson);
                JSONObject res = mgr.executeRpc(stepJson);
                                String stepCmd = stepJson.optString("cmd", "");
                                String resRaw = ("tree".equals(stepCmd) || "ui.observe_state".equals(stepCmd))
                                        ? ShaftMcpMobileAdapter.redactSensitiveNodes(res.toString())
                                        : res.toString();
                                synchronized (groupStepResults) {
                                    try {
                                        groupStepResults.put(new JSONObject(resRaw));
                                    } catch (Exception e) {
                                        mgr.appendLog("Failed to record group step result: " + e.getMessage());
                                    }
                                }
                                return (java.util.Map<String, Object>) ShaftMcpMobileAdapter.MiniJson.parse(resRaw);
                            },
                            (grp, _w) -> {
                                if (mgr.isBatchCancelled(startEpoch)) {
                                    throw new SecurityException("USER_STOPPED_GUIDE: batch cancelled by user Stop Guide tap");
                                }
                                validateMapEpochIfPresent(mgr, grp, false);
                                if (grp.get("observed_state") instanceof java.util.Map) {
                                    return (java.util.Map<String, Object>) grp.get("observed_state");
                                }
                                JSONObject treeRes = mgr.executeRpc(new JSONObject().put("cmd", "tree").put("max_nodes", 80));
                                String scrubbedTree = ShaftMcpMobileAdapter.redactSensitiveNodes(treeRes.toString());
                                return (java.util.Map<String, Object>) ShaftMcpMobileAdapter.MiniJson.parse(scrubbedTree);
                            },
                            stopBg ? () -> stopBgVerifiedRef.set(ensureStopBgSafe(mgr)) : null,
                            0,
                            System.currentTimeMillis()
                    );
                    if (mgr.isBatchCancelled(startEpoch)) {
                        boolean stoppedOk = stopBgVerifiedRef.get() || ensureStopBgSafe(mgr);
                        return buildUserStoppedGuideResult(mgr, snapshotJsonArray(groupStepResults), v3Preauthorized, stoppedOk);
                    }
                    JSONObject out = new JSONObject(ShaftMcpMobileAdapter.MiniJson.stringify(campRep, false));
                    out.put("teardown_stop_bg_verified", stopBg && stopBgVerifiedRef.get());
                    batchCompletedNormally = true;
                    return out;
                } catch (SecurityException se) {
                    if (se.getMessage() != null && se.getMessage().startsWith("USER_STOPPED_GUIDE")) {
                        boolean stoppedOk = stopBgVerifiedRef.get() || ensureStopBgSafe(mgr);
                        return buildUserStoppedGuideResult(mgr, snapshotJsonArray(groupStepResults), v3Preauthorized, stoppedOk);
                    }
                    ensureStopBgSafe(mgr);
                    throw se;
                } catch (IllegalArgumentException iae) {
                    if (iae.getMessage() != null && iae.getMessage().startsWith("EXCLUDE_PACKAGES_INVALID")) {
                        if (!stopBgVerifiedRef.get()) {
                            ensureStopBgSafe(mgr);
                        }
                    }
                    throw iae;
                }
            }

            boolean continueOnError = taskObj.optBoolean("continue_on_error", false);
            JSONArray results = new JSONArray();
            boolean allOk = true;
            boolean cancelled = false;
            boolean stopBgVerified = false;
            String errorMsg = null;

            try {
                for (int i = 0; i < prevalidatedSteps.size(); i++) {
                    if (mgr.isBatchCancelled(startEpoch)) {
                        cancelled = true;
                        break;
                    }
                    validateTaskEpochIfPresent(mgr, prevalidatedRawSteps.getJSONObject(i));
                    JSONObject step = applyOwnerPolicyToStep(
                            prevalidatedSteps.get(i),
                            mgr.buildOwnerPolicy(),
                            ChaosConfigStore.get(this).isPaused(),
                            ChaosConfigStore.get(this).allowMainDisplay());
                    String cmd = step.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
                    if ("wait_ms".equals(cmd)) {
                        long ms = Math.max(0L, Math.min(60_000L, step.optLong("ms", 1000L)));
                        if (sleepCancellable(mgr, startEpoch, ms)) {
                            cancelled = true;
                            break;
                        }
                        results.put(new JSONObject().put("ok", true).put("cmd", "wait_ms").put("waited_ms", ms));
                        continue;
                    }
                    JSONObject stepRes = mgr.executeRpc(step);
                    if ("tree".equals(cmd) || "ui.observe_state".equals(cmd)) {
                        stepRes = new JSONObject(ShaftMcpMobileAdapter.redactSensitiveNodes(stepRes.toString()));
                    }
                    results.put(stepRes);
                    if (mgr.isBatchCancelled(startEpoch)) {
                        cancelled = true;
                        break;
                    }
                    if (!stepRes.optBoolean("ok", false)
                            && !continueOnError
                            && !step.optBoolean("continue_on_error", false)) {
                        allOk = false;
                        errorMsg = stepRes.optString("error", "Step " + i + " failed");
                        break;
                    }
                }
            } catch (SecurityException se) {
                if (se.getMessage() != null && se.getMessage().startsWith("USER_STOPPED_GUIDE")) {
                    cancelled = true;
                } else {
                    throw se;
                }
            } finally {
                if (stopBg || cancelled) {
                    stopBgVerified = ensureStopBgSafe(mgr);
                }
            }

            if (cancelled) {
                return buildUserStoppedGuideResult(mgr, results, v3Preauthorized, stopBgVerified);
            }

            JSONObject out = new JSONObject()
                    .put("ok", allOk)
                    .put("status", allOk ? "completed" : "error")
                    .put("batch_preauthorized", v3Preauthorized)
                    .put("hitl_prompts_triggered", 0)
                    .put("approvals_during_execution", 0)
                    .put("approvals_after_execution", 0)
                    .put("teardown_stop_bg_verified", stopBg && stopBgVerified)
                    .put("unexpected_findings", new JSONArray())
                    .put("steps_executed", results.length())
                    .put("results", results);
            if (errorMsg != null) {
                out.put("error", errorMsg);
            }
            batchCompletedNormally = true;
            return out;
        } finally {
            if (stopBg || (acquireBatchHold && !batchCompletedNormally) || screenWakePolicy.wokeDisplayForSession()) {
                screenWakePolicy.onSessionEnd("batch_complete");
            }
            if (!batchCompletedNormally) {
                mgr.clearBatchLeaseState();
            }
        }
    }

    private static boolean mapListHasSessionStart(Object rawList) {
        if (!(rawList instanceof java.util.List)) {
            return false;
        }
        for (Object sObj : (java.util.List<?>) rawList) {
            if (!(sObj instanceof java.util.Map)) {
                continue;
            }
            Object rawCmd = ((java.util.Map<?, ?>) sObj).get("cmd");
            String sc = rawCmd == null ? "" : String.valueOf(rawCmd).trim().toLowerCase(Locale.ROOT);
            if ("start_bg".equals(sc) || "session.open".equals(sc)) {
                return true;
            }
        }
        return false;
    }

    private static Long extractStrictEpochIfPresent(JSONObject obj) {
        if (obj == null || !obj.has("generation_epoch")) {
            return null;
        }
        Object raw = obj.isNull("generation_epoch") ? null : obj.opt("generation_epoch");
        return ShizukuBridgeManager.parseStrictGenerationEpoch(raw);
    }

    private static void validateTaskEpochIfPresent(ShizukuBridgeManager mgr, JSONObject obj) {
        if (obj == null) {
            return;
        }
        String cmd = obj.optString("cmd", "").trim().toLowerCase(Locale.ROOT);
        String surface = obj.optString("execution_surface", "").trim().toLowerCase(Locale.ROOT);
        if (ShizukuBridgeManager.isTeardownCmd(cmd, surface)) {
            return;
        }
        Long stepEpoch = extractStrictEpochIfPresent(obj);
        if (stepEpoch != null) {
            ChaosEnvelopeVerifier.validateGenerationEpoch(stepEpoch, mgr.currentGenerationEpoch());
        }
    }

    private static void validateMapEpochIfPresent(
            ShizukuBridgeManager mgr,
            java.util.Map<String, Object> map,
            boolean checkTeardown
    ) {
        if (map == null || !map.containsKey("generation_epoch")) {
            return;
        }
        if (checkTeardown) {
            String cmd = String.valueOf(map.getOrDefault("cmd", "")).trim().toLowerCase(Locale.ROOT);
            String surface = String.valueOf(map.getOrDefault("execution_surface", "")).trim().toLowerCase(Locale.ROOT);
            if (ShizukuBridgeManager.isTeardownCmd(cmd, surface)) {
                return;
            }
        }
        long stepEpoch = ShizukuBridgeManager.parseStrictGenerationEpoch(map.get("generation_epoch"));
        ChaosEnvelopeVerifier.validateGenerationEpoch(stepEpoch, mgr.currentGenerationEpoch());
    }

    @SuppressWarnings("unchecked")
    private static void validateGroupMapEpochs(ShizukuBridgeManager mgr, java.util.Map<String, Object> grp) {
        validateMapEpochIfPresent(mgr, grp, false);
        for (String key : new String[]{"steps", "recovery_nav"}) {
            Object rawList = grp.get(key);
            if (rawList instanceof java.util.List) {
                for (Object elem : (java.util.List<?>) rawList) {
                    if (elem instanceof java.util.Map) {
                        validateMapEpochIfPresent(mgr, (java.util.Map<String, Object>) elem, true);
                    }
                }
            }
        }
    }

    private static JSONArray snapshotJsonArray(JSONArray src) {
        JSONArray copy = new JSONArray();
        synchronized (src) {
            for (int i = 0; i < src.length(); i++) {
                copy.put(src.opt(i));
            }
        }
        return copy;
    }

    private static boolean sleepCancellable(ShizukuBridgeManager mgr, long startEpoch, long ms) {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, ms));
        while (true) {
            if (mgr.isBatchCancelled(startEpoch)) {
                return true;
            }
            long remainingNs = deadlineNs - System.nanoTime();
            if (remainingNs <= 0L) {
                return false;
            }
            long sleepMs = Math.min(100L, Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remainingNs)));
            try {
                Thread.sleep(sleepMs);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new SecurityException("USER_STOPPED_GUIDE: interrupted");
            }
        }
    }

    private static JSONObject buildUserStoppedGuideResult(
            ShizukuBridgeManager mgr,
            JSONArray results,
            boolean v3Preauthorized,
            boolean teardownStopBgVerified
    ) throws Exception {
        return new JSONObject()
                .put("ok", false)
                .put("status", "cancelled")
                .put("error_code", "USER_STOPPED_GUIDE")
                .put("error", "User stopped Guide HUD; batch aborted and background display released.")
                .put("generation_epoch", mgr.currentGenerationEpoch())
                .put("batch_preauthorized", v3Preauthorized)
                .put("teardown_stop_bg_verified", teardownStopBgVerified)
                .put("steps_executed", results.length())
                .put("results", results);
    }

    private boolean ensureStopBgSafe(ShizukuBridgeManager mgr) {
        try {
            JSONObject resp = mgr.executeRpc(new JSONObject().put("cmd", "stop_bg"));
            return resp != null && resp.optBoolean("ok", false);
        } catch (Throwable ignored) {
            return false;
        } finally {
            screenWakePolicy.onSessionEnd("ensure_stop_bg");
            mgr.clearBatchLeaseState();
        }
    }

    private void stopEverything() {
        activeSocketRef = null;
        beaconFetcher.cancelActiveFetch();
        stopStreamFramePump();
        shutdownStreamTxExecutor();
        applyStopPlan(reconnectState.onStopEverything());
    }

    private void closeAndInterrupt(Object socketObj, Object threadObj) {
        Rfc6455TlsWebSocket s = (Rfc6455TlsWebSocket) socketObj;
        Thread t = (Thread) threadObj;
        if (s != null) {
            new Thread(s::close, "chaoscontrol-ws-close").start();
        }
        if (t != null) t.interrupt();
    }

    private void applyStopPlan(RelayReconnectStateMachine.StopPlan plan) {
        if (!plan.shouldProceed) {
            return;
        }
        closeAndInterrupt(plan.socketToClose, plan.threadToInterrupt);
        if (!reconnectState.isCurrentGeneration(plan.expectedGen)) {
            return;
        }
        ShizukuBridgeManager.get(this).releaseBackgroundScreensNow();
        ShizukuBridgeManager.get(this).setRelayState("DISCONNECTED");
        releaseWakeLock();
    }

    private void promoteToForeground(String text) {
        try {
            Notification n = buildNotification(text);
            if (Build.VERSION.SDK_INT >= 34) {
                try {
                    startForeground(
                            NOTIF_ID,
                            n,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
                                    | ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
                } catch (RuntimeException re) {
                    // Fallback cleanly if an older OEM build restricts remoteMessaging FGS type.
                    startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
                }
            } else {
                startForeground(NOTIF_ID, n);
            }
        } catch (RuntimeException re) {
            ShizukuBridgeManager.get(this).appendLog("FGS start guard: " + re.getMessage());
        }
    }

    private void updateNotification(String text) {
        if (!ChaosConfigStore.get(this).notificationsEnabled()) return;
        try {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null) nm.notify(NOTIF_ID, buildNotification(text));
        } catch (RuntimeException ignored) {
        }
    }

    private Notification buildNotification(String statusText) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(
                this, 1, openIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent stopIntent = new Intent(this, ChaosRelayService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 2, stopIntent, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Action stopAction = new Notification.Action.Builder(
                null, "Stop & Close Screen", stopPi).build();

        return new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_chaoscontrol)
                .setContentTitle("ChaosControl Background Bridge")
                .setContentText(statusText)
                .setContentIntent(openPi)
                .setOngoing(true)
                .addAction(stopAction)
                .build();
    }

    private void ensureChannel() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        ensureBridgeChannel(nm);
    }

    private static void ensureBridgeChannel(NotificationManager nm) {
        if (nm == null) return;
        try {
            nm.deleteNotificationChannel(LEGACY_CHANNEL_ID);
        } catch (RuntimeException ignored) {
        }
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, "ChaosControl Background Relay", NotificationManager.IMPORTANCE_DEFAULT);
        ch.setDescription("Keeps the remote control & virtual display bridge reachable while screen sleeps.");
        ch.setSound(null, null);
        ch.enableVibration(false);
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);
    }

    /**
     * Surfaces an actionable reconnect notification and schedules a JobScheduler retry nudge
     * when Android 15+ / One UI FGS start restrictions block MY_PACKAGE_REPLACED or BOOT_COMPLETED restart (#432).
     */
    static void notifyPostUpdateRecovery(Context context, String action) {
        if (context == null) {
            return;
        }
        Context appCtx = context.getApplicationContext();
        postRecoveryNotificationOnly(appCtx, action);
        try {
            JobScheduler scheduler = appCtx.getSystemService(JobScheduler.class);
            if (scheduler != null) {
                android.os.PersistableBundle extras = new android.os.PersistableBundle();
                extras.putString(
                        PostUpdateReconnectJobService.EXTRA_RECOVERY_ACTION,
                        action == null ? PackageReplacedReceiver.ACTION_MY_PACKAGE_REPLACED : action);
                JobInfo job = new JobInfo.Builder(
                        RECOVERY_JOB_ID,
                        new ComponentName(appCtx, PostUpdateReconnectJobService.class))
                        .setExtras(extras)
                        .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                        .setMinimumLatency(15_000L)
                        .setOverrideDeadline(120_000L)
                        .setPersisted(false)
                        .build();
                scheduler.schedule(job);
            }
        } catch (RuntimeException exc) {
            Log.w(LOG_TAG, "Post-update reconnect job scheduling skipped: " + exc.getClass().getSimpleName());
        }
    }

    static void postRecoveryNotificationOnly(Context context, String action) {
        if (context == null) {
            return;
        }
        Context appCtx = context.getApplicationContext();
        if (!ChaosConfigStore.get(appCtx).notificationsEnabled()) {
            return;
        }
        try {
            NotificationManager nm = appCtx.getSystemService(NotificationManager.class);
            if (nm == null) {
                return;
            }
            ensureBridgeChannel(nm);
            boolean isBoot = PackageReplacedReceiver.ACTION_BOOT_COMPLETED.equals(action);
            String title = isBoot ? "Chaos Control rebooted" : "Chaos Control updated";
            String body = isBoot
                    ? "Tap to resume background relay after device restart."
                    : "Tap to resume background relay after update.";
            Intent openIntent = new Intent(appCtx, MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent openPi = PendingIntent.getActivity(
                    appCtx, RECOVERY_NOTIF_ID, openIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification notif = new Notification.Builder(appCtx, CHANNEL_ID)
                    .setSmallIcon(R.drawable.ic_stat_chaoscontrol)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setContentIntent(openPi)
                    .setAutoCancel(true)
                    .build();
            nm.notify(RECOVERY_NOTIF_ID, notif);
        } catch (RuntimeException exc) {
            Log.w(LOG_TAG, "Post-update recovery notification skipped: " + exc.getClass().getSimpleName());
        }
    }

    static void clearPostUpdateRecovery(Context context) {
        if (context == null) {
            return;
        }
        Context appCtx = context.getApplicationContext();
        ChaosConfigStore.get(appCtx).clearPostUpdateRecoveryPending();
        try {
            NotificationManager nm = appCtx.getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.cancel(RECOVERY_NOTIF_ID);
            }
        } catch (RuntimeException ignored) {
        }
        try {
            JobScheduler scheduler = appCtx.getSystemService(JobScheduler.class);
            if (scheduler != null) {
                scheduler.cancel(RECOVERY_JOB_ID);
            }
        } catch (RuntimeException ignored) {
        }
    }

    private void acquireWakeLock() {
        try {
            PowerManager pm = getSystemService(PowerManager.class);
            if (pm != null && wakeLock == null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "ChaosControl::RelayWakeLock");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire();
            }
        } catch (Throwable ignored) {
        }
    }

    private void releaseWakeLock() {
        screenWakePolicy.onDisconnect();
        try {
            if (wakeLock != null && wakeLock.isHeld()) {
                wakeLock.release();
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void onDestroy() {
        destroyed = true;
        unregisterNetworkCallback();
        screenWakePolicy.onDestroy();
        stopEverything();
        shutdownStreamFramePump();
        shutdownStreamTxExecutor();
        rpcPool.shutdownNow();
        heartbeatExec.shutdownNow();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
