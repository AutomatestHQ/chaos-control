package org.automatest.chaoscontrol;

import org.json.JSONObject;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECField;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.EllipticCurve;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Set;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-JDK 17 mutually authenticated ephemeral ECDH-P256 + HKDF-SHA256 stream key exchange
 * (ADR-010, AutomatestHQ/chaos-control#427 BUG-04).
 *
 * <p>Enables Android-to-Android (A2A) E2EE {@code stream.frame} mirroring across isolated mobile
 * vaults without sharing long-term {@code e2ee_master_key} values. Zero {@code android.*} imports
 * so both Android APK builds and zero-SDK JDK 17 cross-language parity tests execute identical code.</p>
 */
public final class StreamE2eeKeyExchange {
    public static final int KEX_VERSION = 1;
    public static final String KEX_SUITE = "ecdh-p256-hkdf-sha256";
    public static final String OFFER_DOMAIN = "chaos-control-a2a-kex-offer-v1";
    public static final String RESPONSE_DOMAIN = "chaos-control-a2a-kex-response-v1";
    public static final String HKDF_INFO_PREFIX = "chaos-control-a2a-stream-v1";
    public static final int NONCE_LEN = 16;
    public static final int SESSION_ID_BYTES = 16;
    public static final int SESSION_KEY_LEN = 32;
    private static final int MAX_SPKI_B64_LEN = 512;
    private static final int MAX_SIG_B64_LEN = 512;

    // NIST P-256 (secp256r1) domain parameters for fail-closed peer public key validation.
    private static final BigInteger P256_P = new BigInteger(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    private static final BigInteger P256_A = new BigInteger(
            "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16);
    private static final BigInteger P256_B = new BigInteger(
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    private static final BigInteger P256_N = new BigInteger(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    private static final BigInteger P256_GX = new BigInteger(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16);
    private static final BigInteger P256_GY = new BigInteger(
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16);

    private StreamE2eeKeyExchange() {}

    public static final class PendingOffer {
        private volatile KeyPair ephKeyPair;
        private final byte[] ephPubSpkiDer;
        private final String ephPubSpkiSha256;
        private final byte[] viewerNonce;
        private final String viewerNonceB64;
        private final String sessionId;
        private final String canonicalTargetHost;
        private final String viewerIdentitySpkiSha256;
        private final JSONObject offerJson;
        private volatile boolean consumed = false;

        PendingOffer(
                KeyPair ephKeyPair,
                byte[] ephPubSpkiDer,
                String ephPubSpkiSha256,
                byte[] viewerNonce,
                String viewerNonceB64,
                String sessionId,
                String canonicalTargetHost,
                String viewerIdentitySpkiSha256,
                JSONObject offerJson
        ) {
            this.ephKeyPair = ephKeyPair;
            this.ephPubSpkiDer = ephPubSpkiDer;
            this.ephPubSpkiSha256 = ephPubSpkiSha256;
            this.viewerNonce = viewerNonce;
            this.viewerNonceB64 = viewerNonceB64;
            this.sessionId = sessionId;
            this.canonicalTargetHost = canonicalTargetHost;
            this.viewerIdentitySpkiSha256 = viewerIdentitySpkiSha256;
            this.offerJson = offerJson;
        }

        public String sessionId() {
            return sessionId;
        }

        public String canonicalTargetHost() {
            return canonicalTargetHost;
        }

        public JSONObject offerJson() {
            try {
                return new JSONObject(offerJson.toString());
            } catch (Exception e) {
                throw new IllegalStateException("Failed cloning offer JSON", e);
            }
        }

        public synchronized void destroy() {
            consumed = true;
            ephKeyPair = null;
            Arrays.fill(viewerNonce, (byte) 0);
        }

        synchronized boolean isConsumed() {
            return consumed || ephKeyPair == null;
        }
    }

    public static final class SessionKey {
        private final String sessionId;
        private final String canonicalHostId;
        private final byte[] keyBytes;
        private volatile boolean destroyed = false;

        SessionKey(String sessionId, String canonicalHostId, byte[] keyBytes) {
            this.sessionId = sessionId;
            this.canonicalHostId = canonicalHostId;
            this.keyBytes = keyBytes;
        }

        public String sessionId() {
            return sessionId;
        }

        public String canonicalHostId() {
            return canonicalHostId;
        }

        public synchronized byte[] copyKeyBytesOrNull() {
            if (destroyed || keyBytes == null || keyBytes.length != SESSION_KEY_LEN) {
                return null;
            }
            return Arrays.copyOf(keyBytes, keyBytes.length);
        }

        public synchronized void destroy() {
            if (!destroyed) {
                destroyed = true;
                if (keyBytes != null) {
                    Arrays.fill(keyBytes, (byte) 0);
                }
            }
        }

        public boolean isDestroyed() {
            return destroyed;
        }
    }

    public static final class HostExchangeResult {
        public final SessionKey sessionKey;
        public final JSONObject responseJson;

        HostExchangeResult(SessionKey sessionKey, JSONObject responseJson) {
            this.sessionKey = sessionKey;
            this.responseJson = responseJson;
        }
    }

    public static String deriveCanonicalAndroidDeviceId(String spkiSha256) {
        if (!ChaosEnvelopeVerifier.isLowerHex64(spkiSha256)) {
            return "";
        }
        return "dev-android-" + spkiSha256.substring(0, 12);
    }

    public static PendingOffer createOffer(
            KeyPair viewerIdentityKeyPair,
            String canonicalTargetHost,
            SecureRandom rng
    ) throws Exception {
        if (viewerIdentityKeyPair == null
                || viewerIdentityKeyPair.getPrivate() == null
                || viewerIdentityKeyPair.getPublic() == null) {
            throw new SecurityException("KEX_OFFER_INVALID: viewer identity keypair missing");
        }
        String cleanHost = validateHostId(canonicalTargetHost);
        SecureRandom effRng = rng != null ? rng : new SecureRandom();

        KeyPair ephKp = generateP256KeyPair(effRng);
        byte[] ephPubDer = ephKp.getPublic().getEncoded();
        validateP256PublicKey(ephPubDer, "viewer_eph_spki_b64");
        String ephPubB64 = Base64.getEncoder().encodeToString(ephPubDer);
        String ephPubSha = ChaosEnvelopeVerifier.sha256Hex(ephPubDer);

        byte[] viewerIdPubDer = viewerIdentityKeyPair.getPublic().getEncoded();
        validateP256PublicKey(viewerIdPubDer, "viewer_identity_spki");
        String viewerIdSha = ChaosEnvelopeVerifier.sha256Hex(viewerIdPubDer);

        byte[] nonce = new byte[NONCE_LEN];
        effRng.nextBytes(nonce);
        String nonceB64 = Base64.getEncoder().encodeToString(nonce);

        byte[] sidBytes = new byte[SESSION_ID_BYTES];
        effRng.nextBytes(sidBytes);
        String sessionId = toLowerHex(sidBytes);

        byte[] transcript = buildOfferTranscript(sessionId, cleanHost, viewerIdSha, ephPubSha, nonceB64);
        byte[] sigDer = signEcdsaP256(viewerIdentityKeyPair.getPrivate(), transcript);
        String sigB64 = Base64.getEncoder().encodeToString(sigDer);

        JSONObject offerJson = new JSONObject()
                .put("v", KEX_VERSION)
                .put("suite", KEX_SUITE)
                .put("session_id", sessionId)
                .put("viewer_eph_spki_b64", ephPubB64)
                .put("viewer_nonce_b64", nonceB64)
                .put("viewer_sig_b64", sigB64);

        return new PendingOffer(
                ephKp,
                ephPubDer,
                ephPubSha,
                nonce,
                nonceB64,
                sessionId,
                cleanHost,
                viewerIdSha,
                offerJson);
    }

    public static HostExchangeResult acceptOffer(
            JSONObject offer,
            KeyPair hostIdentityKeyPair,
            JSONObject hostPeerCert,
            byte[] verifiedViewerIdentitySpkiDer,
            String canonicalHostId,
            SecureRandom rng
    ) throws Exception {
        if (offer == null) {
            throw new SecurityException("KEX_OFFER_INVALID: missing e2ee_kex object");
        }
        if (hostIdentityKeyPair == null
                || hostIdentityKeyPair.getPrivate() == null
                || hostIdentityKeyPair.getPublic() == null) {
            throw new SecurityException("KEX_HOST_KEY_MISSING: host identity keypair unavailable");
        }
        if (hostPeerCert == null) {
            throw new SecurityException("HOST_CERT_UNAVAILABLE: host owner-signed PeerStreamCapabilityCert missing");
        }
        if (verifiedViewerIdentitySpkiDer == null || verifiedViewerIdentitySpkiDer.length == 0) {
            throw new SecurityException("KEX_VIEWER_AUTH_REQUIRED: verified viewer SPKI missing");
        }
        validateP256PublicKey(verifiedViewerIdentitySpkiDer, "viewer_identity_spki");
        String cleanHost = validateHostId(canonicalHostId);

        Object rawV = offer.opt("v");
        if (!(rawV instanceof Integer || rawV instanceof Long) || ((Number) rawV).intValue() != KEX_VERSION) {
            throw new SecurityException("KEX_OFFER_INVALID: unsupported e2ee_kex version");
        }
        String suite = offer.optString("suite", "").trim();
        if (!KEX_SUITE.equals(suite)) {
            throw new SecurityException("KEX_OFFER_INVALID: unsupported e2ee_kex suite");
        }
        String sessionId = offer.optString("session_id", "").trim();
        if (!isLowerHex32(sessionId)) {
            throw new SecurityException("KEX_OFFER_INVALID: session_id must be 32 lowercase hex chars");
        }
        String viewerEphB64 = offer.optString("viewer_eph_spki_b64", "").trim();
        byte[] viewerEphDer = decodeStrictBase64(viewerEphB64, MAX_SPKI_B64_LEN, "KEX_OFFER_INVALID");
        ECPublicKey viewerEphPub = validateP256PublicKey(viewerEphDer, "viewer_eph_spki_b64");
        String viewerEphSha = ChaosEnvelopeVerifier.sha256Hex(viewerEphDer);

        String viewerNonceB64 = offer.optString("viewer_nonce_b64", "").trim();
        byte[] viewerNonce = decodeStrictBase64(viewerNonceB64, 64, "KEX_OFFER_INVALID");
        if (viewerNonce.length != NONCE_LEN) {
            throw new SecurityException("KEX_OFFER_INVALID: viewer_nonce must be 16 bytes");
        }
        String canonicalViewerNonceB64 = Base64.getEncoder().encodeToString(viewerNonce);
        if (!canonicalViewerNonceB64.equals(viewerNonceB64)) {
            throw new SecurityException("KEX_OFFER_INVALID: viewer_nonce_b64 must be canonical base64");
        }

        String viewerSigB64 = offer.optString("viewer_sig_b64", "").trim();
        byte[] viewerSigDer = decodeStrictBase64(viewerSigB64, MAX_SIG_B64_LEN, "KEX_OFFER_SIG_INVALID");
        String viewerIdSha = ChaosEnvelopeVerifier.sha256Hex(verifiedViewerIdentitySpkiDer);
        byte[] offerTranscript = buildOfferTranscript(sessionId, cleanHost, viewerIdSha, viewerEphSha, viewerNonceB64);
        if (!ChaosEnvelopeVerifier.verifyEcdsaSignature(verifiedViewerIdentitySpkiDer, offerTranscript, viewerSigDer)) {
            throw new SecurityException("KEX_OFFER_SIG_INVALID: viewer e2ee_kex ECDSA signature failed");
        }

        SecureRandom effRng = rng != null ? rng : new SecureRandom();
        KeyPair hostEphKp = generateP256KeyPair(effRng);
        byte[] hostEphDer = hostEphKp.getPublic().getEncoded();
        validateP256PublicKey(hostEphDer, "host_eph_spki_b64");
        String hostEphB64 = Base64.getEncoder().encodeToString(hostEphDer);
        String hostEphSha = ChaosEnvelopeVerifier.sha256Hex(hostEphDer);

        byte[] hostIdPubDer = hostIdentityKeyPair.getPublic().getEncoded();
        validateP256PublicKey(hostIdPubDer, "host_spki_b64");
        String hostIdPubB64 = Base64.getEncoder().encodeToString(hostIdPubDer);
        String hostIdSha = ChaosEnvelopeVerifier.sha256Hex(hostIdPubDer);

        byte[] hostNonce = new byte[NONCE_LEN];
        effRng.nextBytes(hostNonce);
        String hostNonceB64 = Base64.getEncoder().encodeToString(hostNonce);

        byte[] sessionKeyBytes = deriveSessionKey(
                hostEphKp.getPrivate(),
                viewerEphPub,
                viewerNonce,
                hostNonce,
                sessionId,
                cleanHost,
                viewerIdSha,
                hostIdSha);

        byte[] responseTranscript = buildResponseTranscript(
                sessionId,
                cleanHost,
                viewerIdSha,
                hostIdSha,
                viewerEphSha,
                hostEphSha,
                viewerNonceB64,
                hostNonceB64);
        byte[] hostSigDer = signEcdsaP256(hostIdentityKeyPair.getPrivate(), responseTranscript);
        String hostSigB64 = Base64.getEncoder().encodeToString(hostSigDer);

        JSONObject responseJson = new JSONObject()
                .put("v", KEX_VERSION)
                .put("suite", KEX_SUITE)
                .put("session_id", sessionId)
                .put("host_eph_spki_b64", hostEphB64)
                .put("host_nonce_b64", hostNonceB64)
                .put("host_spki_b64", hostIdPubB64)
                .put("host_peer_cert", new JSONObject(hostPeerCert.toString()))
                .put("host_sig_b64", hostSigB64);

        return new HostExchangeResult(new SessionKey(sessionId, cleanHost, sessionKeyBytes), responseJson);
    }

    public static SessionKey completeOffer(
            PendingOffer offer,
            JSONObject response,
            String ownerSpkiB64,
            Set<String> revokedSpkis,
            int minCertEpoch,
            long nowMs
    ) throws Exception {
        if (offer == null) {
            throw new SecurityException("KEX_VERIFY_FAILED: no active pending e2ee_kex offer");
        }
        final KeyPair ephKp;
        final byte[] viewerNonceCopy;
        synchronized (offer) {
            if (offer.isConsumed()) {
                throw new SecurityException("KEX_VERIFY_FAILED: e2ee_kex offer already consumed or destroyed");
            }
            ephKp = offer.ephKeyPair;
            viewerNonceCopy = Arrays.copyOf(offer.viewerNonce, offer.viewerNonce.length);
            offer.destroy();
        }
        try {
            if (response == null) {
                throw new SecurityException("KEX_VERIFY_FAILED: missing e2ee_kex_response");
            }
            Object rawV = response.opt("v");
            if (!(rawV instanceof Integer || rawV instanceof Long) || ((Number) rawV).intValue() != KEX_VERSION) {
                throw new SecurityException("KEX_VERIFY_FAILED: unsupported e2ee_kex_response version");
            }
            String suite = response.optString("suite", "").trim();
            if (!KEX_SUITE.equals(suite)) {
                throw new SecurityException("KEX_VERIFY_FAILED: unsupported e2ee_kex_response suite");
            }
            String respSessionId = response.optString("session_id", "").trim();
            if (!isLowerHex32(respSessionId)
                    || !ChaosEnvelopeVerifier.constantTimeEqualsAscii(offer.sessionId, respSessionId)) {
                throw new SecurityException("KEX_SESSION_MISMATCH: response session_id does not match active offer");
            }

            String hostEphB64 = response.optString("host_eph_spki_b64", "").trim();
            byte[] hostEphDer = decodeStrictBase64(hostEphB64, MAX_SPKI_B64_LEN, "KEX_VERIFY_FAILED");
            ECPublicKey hostEphPub = validateP256PublicKey(hostEphDer, "host_eph_spki_b64");
            String hostEphSha = ChaosEnvelopeVerifier.sha256Hex(hostEphDer);

            String hostNonceB64 = response.optString("host_nonce_b64", "").trim();
            byte[] hostNonce = decodeStrictBase64(hostNonceB64, 64, "KEX_VERIFY_FAILED");
            if (hostNonce.length != NONCE_LEN) {
                throw new SecurityException("KEX_VERIFY_FAILED: host_nonce must be 16 bytes");
            }
            String canonicalHostNonceB64 = Base64.getEncoder().encodeToString(hostNonce);
            if (!canonicalHostNonceB64.equals(hostNonceB64)) {
                throw new SecurityException("KEX_VERIFY_FAILED: host_nonce_b64 must be canonical base64");
            }

            String hostSpkiB64 = response.optString("host_spki_b64", "").trim();
            byte[] hostSpkiDer = decodeStrictBase64(hostSpkiB64, MAX_SPKI_B64_LEN, "KEX_VERIFY_FAILED");
            validateP256PublicKey(hostSpkiDer, "host_spki_b64");
            String hostIdSha = ChaosEnvelopeVerifier.sha256Hex(hostSpkiDer);

            JSONObject hostPeerCert = response.optJSONObject("host_peer_cert");
            ChaosEnvelopeVerifier.VerifiedPeerStreamCert verifiedCert =
                    ChaosEnvelopeVerifier.verifyPeerStreamCertDetails(
                            hostPeerCert, ownerSpkiB64, revokedSpkis, minCertEpoch, nowMs);
            if (!ChaosEnvelopeVerifier.constantTimeEqualsAscii(hostIdSha, verifiedCert.viewerDeviceSpkiSha256)) {
                throw new SecurityException("KEX_HOST_IDENTITY_MISMATCH: host_spki_b64 does not match host_peer_cert");
            }

            String targetHostLower = offer.canonicalTargetHost.toLowerCase(Locale.ROOT);
            if (targetHostLower.startsWith("dev-android-")) {
                String identityBindingSha = (verifiedCert.enrolledDeviceSpkiSha256 != null
                        && !verifiedCert.enrolledDeviceSpkiSha256.isEmpty())
                        ? verifiedCert.enrolledDeviceSpkiSha256
                        : verifiedCert.viewerDeviceSpkiSha256;
                String expectedCanonical = deriveCanonicalAndroidDeviceId(identityBindingSha);
                if (!ChaosEnvelopeVerifier.constantTimeEqualsAscii(expectedCanonical, targetHostLower)) {
                    throw new SecurityException(
                            "KEX_HOST_IDENTITY_MISMATCH: responding host SPKI does not match target canonical device ID");
                }
            }

            String hostSigB64 = response.optString("host_sig_b64", "").trim();
            byte[] hostSigDer = decodeStrictBase64(hostSigB64, MAX_SIG_B64_LEN, "KEX_RESPONSE_SIG_INVALID");
            byte[] responseTranscript = buildResponseTranscript(
                    offer.sessionId,
                    offer.canonicalTargetHost,
                    offer.viewerIdentitySpkiSha256,
                    hostIdSha,
                    offer.ephPubSpkiSha256,
                    hostEphSha,
                    offer.viewerNonceB64,
                    hostNonceB64);
            if (!ChaosEnvelopeVerifier.verifyEcdsaSignature(hostSpkiDer, responseTranscript, hostSigDer)) {
                throw new SecurityException("KEX_RESPONSE_SIG_INVALID: host e2ee_kex_response ECDSA signature failed");
            }

            byte[] sessionKeyBytes = deriveSessionKey(
                    ephKp.getPrivate(),
                    hostEphPub,
                    viewerNonceCopy,
                    hostNonce,
                    offer.sessionId,
                    offer.canonicalTargetHost,
                    offer.viewerIdentitySpkiSha256,
                    hostIdSha);
            return new SessionKey(offer.sessionId, offer.canonicalTargetHost, sessionKeyBytes);
        } finally {
            Arrays.fill(viewerNonceCopy, (byte) 0);
        }
    }

    public static byte[] buildFrameAad(String canonicalHostId, String displayLabel, long tsMs, String sessionId) {
        String host = canonicalHostId == null ? "" : canonicalHostId;
        String disp = displayLabel == null ? "display-0" : displayLabel;
        String sid = sessionId == null ? "" : sessionId;
        if (host.contains("|") || disp.contains("|") || sid.contains("|")) {
            throw new SecurityException("KEX_AAD_INVALID: frame AAD components must not contain '|'");
        }
        String base = "stream.frame|" + host + "|" + disp + "|" + tsMs;
        if (!sid.isEmpty()) {
            return (base + "|" + sid).getBytes(StandardCharsets.UTF_8);
        }
        return base.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] encryptFrame(byte[] key32, byte[] iv12, byte[] rawFrame, byte[] aad) throws Exception {
        if (key32 == null || key32.length != SESSION_KEY_LEN) {
            throw new SecurityException("KEX_KEY_INVALID: AES-256-GCM key must be 32 bytes");
        }
        if (iv12 == null || iv12.length != 12) {
            throw new SecurityException("KEX_IV_INVALID: AES-256-GCM IV must be 12 bytes");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, iv12));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(rawFrame);
    }

    public static byte[] decryptFrame(byte[] key32, byte[] iv12, byte[] ctAndTag, byte[] aad) throws Exception {
        if (key32 == null || key32.length != SESSION_KEY_LEN) {
            throw new SecurityException("KEX_KEY_INVALID: AES-256-GCM key must be 32 bytes");
        }
        if (iv12 == null || iv12.length != 12) {
            throw new SecurityException("KEX_IV_INVALID: AES-256-GCM IV must be 12 bytes");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, iv12));
        if (aad != null && aad.length > 0) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(ctAndTag);
    }

    private static byte[] deriveSessionKey(
            PrivateKey localEphPriv,
            ECPublicKey remoteEphPub,
            byte[] viewerNonce,
            byte[] hostNonce,
            String sessionId,
            String canonicalHostId,
            String viewerIdSha,
            String hostIdSha
    ) throws Exception {
        byte[] shared = null;
        byte[] saltInput = new byte[viewerNonce.length + hostNonce.length];
        try {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(localEphPriv);
            ka.doPhase(remoteEphPub, true);
            shared = ka.generateSecret();
            if (shared == null || shared.length != 32) {
                throw new SecurityException("KEX_ECDH_INVALID: unexpected ECDH P-256 shared secret length");
            }
            System.arraycopy(viewerNonce, 0, saltInput, 0, viewerNonce.length);
            System.arraycopy(hostNonce, 0, saltInput, viewerNonce.length, hostNonce.length);
            byte[] salt = MessageDigest.getInstance("SHA-256").digest(saltInput);
            byte[] info = (HKDF_INFO_PREFIX + "|" + sessionId + "|" + canonicalHostId
                    + "|" + viewerIdSha + "|" + hostIdSha).getBytes(StandardCharsets.UTF_8);
            return ChaosEnvelopeVerifier.hkdfSha256(shared, salt, info, SESSION_KEY_LEN);
        } finally {
            if (shared != null) {
                Arrays.fill(shared, (byte) 0);
            }
            Arrays.fill(saltInput, (byte) 0);
        }
    }

    private static byte[] buildOfferTranscript(
            String sessionId,
            String canonicalHostId,
            String viewerIdSha,
            String viewerEphSha,
            String viewerNonceB64
    ) {
        return (OFFER_DOMAIN + "|" + sessionId + "|" + canonicalHostId + "|"
                + viewerIdSha + "|" + viewerEphSha + "|" + viewerNonceB64)
                .getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] buildResponseTranscript(
            String sessionId,
            String canonicalHostId,
            String viewerIdSha,
            String hostIdSha,
            String viewerEphSha,
            String hostEphSha,
            String viewerNonceB64,
            String hostNonceB64
    ) {
        return (RESPONSE_DOMAIN + "|" + sessionId + "|" + canonicalHostId + "|"
                + viewerIdSha + "|" + hostIdSha + "|" + viewerEphSha + "|" + hostEphSha
                + "|" + viewerNonceB64 + "|" + hostNonceB64)
                .getBytes(StandardCharsets.UTF_8);
    }

    private static KeyPair generateP256KeyPair(SecureRandom rng) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), rng);
        return kpg.generateKeyPair();
    }

    private static byte[] signEcdsaP256(PrivateKey priv, byte[] transcript) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(priv);
        sig.update(transcript);
        return sig.sign();
    }

    static ECPublicKey validateP256PublicKey(byte[] spkiDer, String fieldName) {
        if (spkiDer == null || spkiDer.length != 91 || spkiDer[26] != 0x04) {
            throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " must be uncompressed 91-byte NIST P-256 SPKI DER");
        }
        try {
            KeyFactory kf = KeyFactory.getInstance("EC");
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spkiDer));
            if (!(pub instanceof ECPublicKey)) {
                throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " is not an EC public key");
            }
            ECPublicKey ecPub = (ECPublicKey) pub;
            ECParameterSpec params = ecPub.getParams();
            if (params == null || params.getCofactor() != 1 || !P256_N.equals(params.getOrder())) {
                throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " is not NIST P-256");
            }
            ECPoint gen = params.getGenerator();
            if (gen == null
                    || !P256_GX.equals(gen.getAffineX())
                    || !P256_GY.equals(gen.getAffineY())) {
                throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " generator mismatch");
            }
            EllipticCurve curve = params.getCurve();
            ECField field = curve.getField();
            if (!(field instanceof ECFieldFp)
                    || !P256_P.equals(((ECFieldFp) field).getP())
                    || !P256_A.equals(curve.getA())
                    || !P256_B.equals(curve.getB())) {
                throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " curve mismatch");
            }
            ECPoint w = ecPub.getW();
            if (w == null || ECPoint.POINT_INFINITY.equals(w)) {
                throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " is point at infinity");
            }
            BigInteger x = w.getAffineX();
            BigInteger y = w.getAffineY();
            if (x == null || y == null
                    || x.signum() < 0 || x.compareTo(P256_P) >= 0
                    || y.signum() < 0 || y.compareTo(P256_P) >= 0) {
                throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " coordinates out of range");
            }
            BigInteger lhs = y.multiply(y).mod(P256_P);
            BigInteger rhs = x.modPow(BigInteger.valueOf(3), P256_P)
                    .add(P256_A.multiply(x))
                    .add(P256_B)
                    .mod(P256_P);
            if (!lhs.equals(rhs)) {
                throw new SecurityException("KEX_KEY_INVALID: " + fieldName + " point not on P-256 curve");
            }
            return ecPub;
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("KEX_KEY_INVALID: invalid EC SPKI for " + fieldName, e);
        }
    }

    private static String validateHostId(String hostId) {
        String clean = hostId == null ? "" : hostId.trim();
        if (clean.isEmpty() || clean.length() > 128 || clean.contains("|")) {
            throw new SecurityException("KEX_HOST_INVALID: canonical host ID must be 1..128 ASCII chars without '|'");
        }
        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            if (c < 0x21 || c > 0x7E) {
                throw new SecurityException("KEX_HOST_INVALID: canonical host ID contains invalid character");
            }
        }
        return clean;
    }

    private static byte[] decodeStrictBase64(String b64, int maxChars, String errCode) {
        if (b64 == null || b64.isEmpty() || b64.length() > maxChars) {
            throw new SecurityException(errCode + ": invalid base64 length");
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(b64);
            if (decoded == null || decoded.length == 0) {
                throw new SecurityException(errCode + ": empty base64 payload");
            }
            if (!Base64.getEncoder().encodeToString(decoded).equals(b64)) {
                throw new SecurityException(errCode + ": non-canonical base64");
            }
            return decoded;
        } catch (IllegalArgumentException e) {
            throw new SecurityException(errCode + ": malformed base64", e);
        }
    }

    private static boolean isLowerHex32(String s) {
        if (s == null || s.length() != 32) {
            return false;
        }
        for (int i = 0; i < 32; i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static String toLowerHex(byte[] bytes) {
        final char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }
}
