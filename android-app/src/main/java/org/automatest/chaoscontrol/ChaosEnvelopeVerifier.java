package org.automatest.chaoscontrol;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fail-Closed Zero-Trust ChaosEnvelope v2 Verifier & Decryptor for Android 12-17+.
 *
 * Security invariants:
 *   1. Hardware KeyStore StrongBox -> TEE automatic fallback for device identity/ECDH keys.
 *   2. Constant-time MessageDigest.isEqual comparison for kid, owner_hash, and canonical AAD.
 *   3. Strict TTL (0 < ttl <= 300_000 ms) and clock-skew (<= +30_000 ms) enforcement.
 *   4. Detached SHA256withECDSA signature check against pinned owner SPKI BEFORE AES-GCM
 *      decryption (Encrypt-then-Sign / AEAD-then-Sign).
 *   5. Bounded 512-slot replay-nonce ring buffer + per-session monotonic sequence guard.
 *   6. RFC 5869 HKDF-SHA256 per-envelope key derivation + AES/GCM/NoPadding (128-bit tag).
 *   7. Strict 12-command allowlist rejecting any shell or unknown command (CWE-78).
 */
public final class ChaosEnvelopeVerifier {
    public static final int ENVELOPE_V = 2;
    public static final String ENVELOPE_ALG = "ECDSA-P256+AES-256-GCM";
    public static final long MAX_TTL_MS = 300_000L;
    public static final long MAX_FUTURE_SKEW_MS = 30_000L;
    public static final String KEYSTORE_ALIAS_DEVICE_EC = "chaos_control_device_p256_v2";

    private static final byte[] SIG_DOMAIN_PREFIX =
            "ChaosEnvelope-v2-SIG\u0000".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HKDF_INFO_PREFIX =
            "ChaosEnvelope-v2-AES256GCM|".getBytes(StandardCharsets.UTF_8);
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = 16;
    private static final int GCM_IV_BYTES = 12;
    private static final int DEFAULT_RING_CAPACITY = 512;

    public static final Set<String> ALLOWED_COMMANDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "ping",
                    "start_bg",
                    "stop_bg",
                    "launch",
                    "deeplink",
                    "wait_ms",
                    "tree",
                    "tap",
                    "swipe",
                    "type",
                    "key",
                    "screenshot"
            ))
    );

    private static final Set<String> FORBIDDEN_KEYS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "shell", "exec", "sh", "bash", "raw_cmd", "su", "command_line"
            ))
    );

    private final boolean enforceGlobalSealedConfig;
    private final String expectedOwnerHash;
    private final String ownerEcdsaSpkiB64;

    private final Object replayLock = new Object();
    private final String[] nonceRing;
    private final Set<String> nonceSet = new HashSet<>();
    private int ringCursor = 0;
    private final Map<String, Long> sessionLastSeq;

    public ChaosEnvelopeVerifier() {
        this(
                true,
                SealedConfig.OWNER_SUB_PBKDF2_SHA256,
                SealedConfig.OWNER_ECDSA_SPKI_B64,
                DEFAULT_RING_CAPACITY
        );
    }

    public ChaosEnvelopeVerifier(
            String expectedOwnerHash,
            String ownerEcdsaSpkiB64,
            int ringCapacity
    ) {
        this(false, expectedOwnerHash, ownerEcdsaSpkiB64, ringCapacity);
    }

    private ChaosEnvelopeVerifier(
            boolean enforceGlobalSealedConfig,
            String expectedOwnerHash,
            String ownerEcdsaSpkiB64,
            int ringCapacity
    ) {
        final int cap = Math.max(16, ringCapacity);
        this.enforceGlobalSealedConfig = enforceGlobalSealedConfig;
        this.expectedOwnerHash = expectedOwnerHash == null ? "" : expectedOwnerHash.trim().toLowerCase(Locale.ROOT);
        this.ownerEcdsaSpkiB64 = ownerEcdsaSpkiB64 == null ? "" : ownerEcdsaSpkiB64.trim();
        this.nonceRing = new String[cap];
        this.sessionLastSeq = new LinkedHashMap<String, Long>(cap, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                return size() > cap;
            }
        };
    }

    public static boolean isChaosEnvelopeV2(JSONObject obj) {
        if (obj == null) return false;
        return (obj.optInt("v", 0) == ENVELOPE_V || "2.0".equals(obj.optString("version", "")))
                && ENVELOPE_ALG.equals(obj.optString("alg", ""))
                && obj.has("ciphertext_b64")
                && obj.has("sig_b64");
    }

    /**
     * Provision or load hardware-backed NIST P-256 device keypair in AndroidKeyStore,
     * preferring dedicated StrongBox HSM and falling back cleanly to hardware TEE.
     */
    public static PublicKey ensureDeviceHardwareKey(String alias) throws Exception {
        String targetAlias = (alias == null || alias.trim().isEmpty()) ? KEYSTORE_ALIAS_DEVICE_EC : alias.trim();
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(targetAlias)) {
            java.security.cert.Certificate cert = ks.getCertificate(targetAlias);
            if (cert != null) {
                return cert.getPublicKey();
            }
        }
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                return generateAndroidKeyStoreEcKey(targetAlias, true).getPublic();
            } catch (Throwable strongBoxUnavailable) {
                // Automatic fallback from StrongBox SE to hardware-backed TEE
            }
        }
        return generateAndroidKeyStoreEcKey(targetAlias, false).getPublic();
    }

    private static KeyPair generateAndroidKeyStoreEcKey(String alias, boolean strongBox) throws Exception {
        int purposes = KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY;
        if (Build.VERSION.SDK_INT >= 31) {
            purposes |= KeyProperties.PURPOSE_AGREE_KEY;
        }
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(alias, purposes)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256);
        if (strongBox && Build.VERSION.SDK_INT >= 28) {
            builder.setIsStrongBoxBacked(true);
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        kpg.initialize(builder.build());
        return kpg.generateKeyPair();
    }

    public JSONObject openAndVerify(JSONObject envelope, byte[] e2eeMasterKey) {
        return openAndVerify(envelope, e2eeMasterKey, System.currentTimeMillis());
    }

    /**
     * Execute 5-stage fail-closed verification and return the authenticated inner task JSONObject.
     */
    public JSONObject openAndVerify(JSONObject envelope, byte[] e2eeMasterKey, long nowMs) {
        if (enforceGlobalSealedConfig) {
            SealedConfig.assertSealedOrThrow();
        } else if (expectedOwnerHash.isEmpty()
                || ownerEcdsaSpkiB64.isEmpty()
                || expectedOwnerHash.contains("REPLACE_WITH_")
                || ownerEcdsaSpkiB64.contains("REPLACE_WITH_")) {
            throw new SecurityException("EX_CONFIG(78): Unsealed verifier configuration refuses execution");
        }
        if (envelope == null) {
            throw new SecurityException("ENVELOPE_MALFORMED: null envelope");
        }
        if (e2eeMasterKey == null || e2eeMasterKey.length != 32) {
            throw new SecurityException("KEY_INVALID: 256-bit E2EE master key required");
        }

        int v = envelope.optInt("v", -1);
        String ver = envelope.optString("version", "2.0");
        String alg = envelope.optString("alg", "");
        if (v != ENVELOPE_V || !"2.0".equals(ver) || !ENVELOPE_ALG.equals(alg)) {
            throw new SecurityException("ALG_UNSUPPORTED: unsupported envelope version or algorithm");
        }

        final byte[] ownerSpkiDer;
        final String expectedKid;
        try {
            ownerSpkiDer = Base64.getDecoder().decode(ownerEcdsaSpkiB64);
            expectedKid = SealedConfig.toLowerHex(
                    MessageDigest.getInstance("SHA-256").digest(ownerSpkiDer));
        } catch (Exception e) {
            throw new SecurityException("SPKI_INVALID: invalid pinned owner SPKI", e);
        }

        // Stage 1: Constant-time kid & owner_hash verification + canonical AAD binding
        String gotKid = envelope.optString("kid", "").trim().toLowerCase(Locale.ROOT);
        if (gotKid.isEmpty() || !constantTimeEqualsAscii(expectedKid, gotKid)) {
            throw new SecurityException("KID_MISMATCH: envelope key ID does not match pinned owner SPKI");
        }

        String gotOwnerHash = envelope.optString("owner_hash", "").trim().toLowerCase(Locale.ROOT);
        if (gotOwnerHash.isEmpty() || !constantTimeEqualsAscii(expectedOwnerHash, gotOwnerHash)) {
            throw new SecurityException("OWNER_HASH_MISMATCH: owner identity digest mismatch");
        }

        final long issuedAtMs;
        final long expiresAtMs;
        final long seq;
        final String taskId;
        final String sessionId;
        final String nonceB64;
        final byte[] nonceBytes;
        final byte[] ivBytes;
        final byte[] aadBytes;
        final byte[] ciphertext;
        final byte[] tagBytes;
        final byte[] sigDer;
        try {
            issuedAtMs = envelope.getLong("issued_at_ms");
            expiresAtMs = envelope.getLong("expires_at_ms");
            seq = envelope.getLong("seq");
            taskId = envelope.getString("task_id").trim();
            sessionId = envelope.optString("session_id", "default").trim();
            nonceB64 = envelope.getString("nonce_b64").trim();
            nonceBytes = Base64.getDecoder().decode(nonceB64);
            ivBytes = Base64.getDecoder().decode(envelope.getString("iv_b64").trim());
            aadBytes = Base64.getDecoder().decode(envelope.getString("aad_b64").trim());
            ciphertext = Base64.getDecoder().decode(envelope.getString("ciphertext_b64").trim());
            tagBytes = Base64.getDecoder().decode(envelope.getString("tag_b64").trim());
            sigDer = Base64.getDecoder().decode(envelope.getString("sig_b64").trim());
        } catch (Exception e) {
            throw new SecurityException("ENVELOPE_MALFORMED: failed decoding envelope fields", e);
        }

        if (taskId.isEmpty() || nonceBytes.length < 16 || ivBytes.length != GCM_IV_BYTES || tagBytes.length != GCM_TAG_BYTES) {
            throw new SecurityException("ENVELOPE_MALFORMED: invalid nonce, IV, tag, or task_id length");
        }

        byte[] expectedAad = buildCanonicalAad(
                ENVELOPE_V, ENVELOPE_ALG, gotKid, gotOwnerHash, sessionId, taskId,
                issuedAtMs, expiresAtMs, seq, nonceB64);
        if (!MessageDigest.isEqual(expectedAad, aadBytes)) {
            throw new SecurityException("AAD_TAMPERED: outer fields do not match canonical AAD");
        }

        // Stage 2: Strict TTL & clock-skew check
        long ttl = expiresAtMs - issuedAtMs;
        if (ttl <= 0L || ttl > MAX_TTL_MS) {
            throw new SecurityException("TTL_WINDOW_INVALID: envelope TTL out of range");
        }
        if (nowMs > expiresAtMs) {
            throw new SecurityException("TTL_EXPIRED: envelope expired");
        }
        if (issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS) {
            throw new SecurityException("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms too far in future");
        }

        // Stage 3: SHA256withECDSA signature verification BEFORE touching AES-GCM ciphertext
        byte[] transcript = buildSignatureTranscript(aadBytes, ivBytes, ciphertext, tagBytes);
        if (!verifyEcdsaSignature(ownerSpkiDer, transcript, sigDer)) {
            throw new SecurityException("SIGNATURE_INVALID: ECDSA P-256 signature rejected before decryption");
        }

        // Stage 4 & 5: Replay check -> HKDF-SHA256 -> AES/GCM/NoPadding -> 12-cmd allowlist -> Replay commit
        synchronized (replayLock) {
            checkReplayLocked(nonceB64, sessionId, seq);

            final JSONObject taskObj;
            try {
                byte[] perEnvelopeKey = hkdfSha256(
                        e2eeMasterKey,
                        nonceBytes,
                        concat(HKDF_INFO_PREFIX, taskId.getBytes(StandardCharsets.UTF_8)),
                        32
                );
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(
                        Cipher.DECRYPT_MODE,
                        new SecretKeySpec(perEnvelopeKey, "AES"),
                        new GCMParameterSpec(GCM_TAG_BITS, ivBytes)
                );
                cipher.updateAAD(aadBytes);
                byte[] ctAndTag = concat(ciphertext, tagBytes);
                byte[] plainBytes = cipher.doFinal(ctAndTag);
                Arrays.fill(perEnvelopeKey, (byte) 0);
                taskObj = new JSONObject(new String(plainBytes, StandardCharsets.UTF_8));
            } catch (SecurityException se) {
                throw se;
            } catch (Exception e) {
                throw new SecurityException("GCM_AUTH_FAILED: AES-256-GCM decryption failed", e);
            }

            validateAllowlistedCommands(taskObj);
            commitReplayLocked(nonceB64, sessionId, seq);
            return taskObj;
        }
    }

    private void checkReplayLocked(String nonceB64, String sessionId, long seq) {
        if (nonceB64.isEmpty() || nonceSet.contains(nonceB64)) {
            throw new SecurityException("REPLAY_DETECTED: duplicate nonce rejected");
        }
        if (seq < 0L) {
            throw new SecurityException("REPLAY_DETECTED: negative sequence rejected");
        }
        Long prevSeq = sessionLastSeq.get(sessionId);
        if (prevSeq != null && seq <= prevSeq) {
            throw new SecurityException("REPLAY_DETECTED: non-monotonic sequence rejected");
        }
    }

    private void commitReplayLocked(String nonceB64, String sessionId, long seq) {
        String evicted = nonceRing[ringCursor];
        if (evicted != null) {
            nonceSet.remove(evicted);
        }
        nonceRing[ringCursor] = nonceB64;
        nonceSet.add(nonceB64);
        ringCursor = (ringCursor + 1) % nonceRing.length;
        sessionLastSeq.put(sessionId, seq);
    }

    public static void validateAllowlistedCommands(JSONObject taskObj) {
        if (taskObj == null) {
            throw new SecurityException("CWE78_CMD_REJECTED: null decrypted task");
        }
        checkNoForbiddenKeys(taskObj);

        boolean hasAction = false;
        if (taskObj.has("cmd")) {
            String cmd = taskObj.optString("cmd", "").trim();
            if (!ALLOWED_COMMANDS.contains(cmd)) {
                throw new SecurityException("CWE78_CMD_REJECTED: disallowed command '" + cmd + "'");
            }
            hasAction = true;
        }

        if (taskObj.has("steps")) {
            JSONArray steps = taskObj.optJSONArray("steps");
            if (steps == null || steps.length() == 0) {
                throw new SecurityException("CWE78_CMD_REJECTED: 'steps' must be a non-empty array");
            }
            for (int i = 0; i < steps.length(); i++) {
                JSONObject step = steps.optJSONObject(i);
                if (step == null) {
                    throw new SecurityException("CWE78_CMD_REJECTED: step " + i + " is not an object");
                }
                checkNoForbiddenKeys(step);
                String scmd = step.optString("cmd", "").trim();
                if (!ALLOWED_COMMANDS.contains(scmd)) {
                    throw new SecurityException(
                            "CWE78_CMD_REJECTED: disallowed step command '" + scmd + "'");
                }
            }
            hasAction = true;
        }

        String goal = taskObj.optString("goal", "").trim();
        if (!goal.isEmpty()) {
            hasAction = true;
        }
        if (!hasAction) {
            throw new SecurityException("CWE78_CMD_REJECTED: task contains no allowlisted action");
        }
    }

    private static void checkNoForbiddenKeys(JSONObject obj) {
        Iterator<String> it = obj.keys();
        while (it.hasNext()) {
            String k = it.next();
            if (k != null && FORBIDDEN_KEYS.contains(k.trim().toLowerCase(Locale.ROOT))) {
                throw new SecurityException("CWE78_CMD_REJECTED: forbidden field '" + k + "'");
            }
        }
    }

    private static boolean verifyEcdsaSignature(byte[] spkiDer, byte[] transcript, byte[] sigDer) {
        try {
            PublicKey pub = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(spkiDer));
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(pub);
            sig.update(transcript);
            return sig.verify(sigDer);
        } catch (Exception e) {
            return false;
        }
    }

    static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) throws Exception {
        byte[] actualSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        Mac extractMac = Mac.getInstance("HmacSHA256");
        extractMac.init(new SecretKeySpec(actualSalt, "HmacSHA256"));
        byte[] prk = extractMac.doFinal(ikm);

        Mac expandMac = Mac.getInstance("HmacSHA256");
        expandMac.init(new SecretKeySpec(prk, "HmacSHA256"));
        ByteArrayOutputStream okm = new ByteArrayOutputStream(length + 32);
        byte[] prev = new byte[0];
        int counter = 1;
        while (okm.size() < length) {
            expandMac.reset();
            expandMac.update(prev);
            expandMac.update(info);
            expandMac.update((byte) (counter & 0xFF));
            prev = expandMac.doFinal();
            okm.write(prev);
            counter++;
        }
        byte[] full = okm.toByteArray();
        Arrays.fill(prk, (byte) 0);
        return Arrays.copyOf(full, length);
    }

    private static byte[] buildCanonicalAad(
            int v,
            String alg,
            String kid,
            String ownerHash,
            String sessionId,
            String taskId,
            long issuedAtMs,
            long expiresAtMs,
            long seq,
            String nonceB64
    ) {
        // Sorted canonical keys matching Python json.dumps(..., sort_keys=True, separators=(",", ":"))
        String json = "{"
                + "\"alg\":" + jsonQuote(alg) + ","
                + "\"expires_at_ms\":" + expiresAtMs + ","
                + "\"issued_at_ms\":" + issuedAtMs + ","
                + "\"kid\":" + jsonQuote(kid) + ","
                + "\"nonce_b64\":" + jsonQuote(nonceB64) + ","
                + "\"owner_hash\":" + jsonQuote(ownerHash) + ","
                + "\"seq\":" + seq + ","
                + "\"session_id\":" + jsonQuote(sessionId) + ","
                + "\"task_id\":" + jsonQuote(taskId) + ","
                + "\"v\":" + v
                + "}";
        return json.getBytes(StandardCharsets.UTF_8);
    }

    private static String jsonQuote(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 4);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static byte[] buildSignatureTranscript(
            byte[] aad, byte[] iv, byte[] ciphertext, byte[] tag
    ) {
        int total = SIG_DOMAIN_PREFIX.length + 16 + aad.length + iv.length + ciphertext.length + tag.length;
        ByteBuffer buf = ByteBuffer.allocate(total);
        buf.put(SIG_DOMAIN_PREFIX);
        buf.putInt(aad.length).put(aad);
        buf.putInt(iv.length).put(iv);
        buf.putInt(ciphertext.length).put(ciphertext);
        buf.putInt(tag.length).put(tag);
        return buf.array();
    }

    private static boolean constantTimeEqualsAscii(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.US_ASCII),
                b.getBytes(StandardCharsets.US_ASCII)
        );
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
