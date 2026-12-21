package org.automatest.chaoscontrol;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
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
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-JDK-17 PC-Free Android Onboarding & OAuth 2.0 PKCE (`S256`) Handshake Manager (`v4.0.0`).
 *
 * Zero `android.*` or `org.json.*` compile-time imports — uses reflection exclusively for optional
 * `AndroidKeyStore` StrongBox -> TEE hardware key provisioning, falling back cleanly to standard
 * JCA `secp256r1` under pure JDK 17 tests.
 *
 * Security invariants:
 *   1. Fail-closed `EX_CONFIG(78)` startup guard until `completeZeroPcHandshake` verifies an
 *      owner-counter-signed pairing acknowledgement (`ChaosZeroPcPairAck-v3`).
 *   2. RFC 7636 OAuth 2.0 PKCE (`S256`) 256-bit `code_verifier` / `code_challenge` + strict
 *      `https://www.googleapis.com/auth/drive.file` single-scope enforcement (rejecting full `drive`).
 *   3. Single-owner Google Drive folder metadata firewall (`shared == false && ownedByMe == true`).
 *   4. Android 11+ (API 30+) Wireless Debugging elevation tracker restricted strictly to loopback
 *      (`127.0.0.1` / `::1`) without requiring a PC USB cable.
 */
public final class ZeroPcPairingManager {

    public static final String DRIVE_FILE_SCOPE = "https://www.googleapis.com/auth/drive.file";
    public static final String PAIRING_REQ_SCHEMA = "chaos-zero-pc-pairing-request/v3";
    public static final String PAIRING_ACK_SCHEMA = "chaos-zero-pc-pairing-ack/v3";
    public static final String SEALED_STATE_SCHEMA = "chaos-zero-pc-sealed-state/v3";
    public static final String DEFAULT_KEY_ALIAS = "chaos_control_zero_pc_p256_v3";
    public static final Pattern NICKNAME_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9_-]{1,23}$");

    private static final byte[] REQ_SIG_PREFIX =
            "ChaosZeroPcPairReq-v3\u0000".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ACK_SIG_PREFIX =
            "ChaosZeroPcPairAck-v3\u0000".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] STATE_HMAC_PREFIX =
            "ChaosZeroPcStateHmac-v3\u0000".getBytes(StandardCharsets.US_ASCII);

    public enum WirelessDebuggingState {
        UNPAIRED,
        LOOPBACK_PAIRING,
        SHIZUKU_UID2000_ACTIVE
    }

    public static final class DeviceIdentity {
        public final String alias;
        public final PublicKey publicKey;
        public final PrivateKey privateKey;
        public final String spkiB64;
        public final String spkiSha256;
        public final boolean hardwareBacked;

        DeviceIdentity(
                String alias,
                PublicKey publicKey,
                PrivateKey privateKey,
                boolean hardwareBacked
        ) throws Exception {
            this.alias = alias;
            this.publicKey = publicKey;
            this.privateKey = privateKey;
            byte[] der = publicKey.getEncoded();
            this.spkiB64 = Base64.getEncoder().encodeToString(der);
            this.spkiSha256 = SealedConfig.toLowerHex(
                    MessageDigest.getInstance("SHA-256").digest(der));
            this.hardwareBacked = hardwareBacked;
        }
    }

    public static final class PkceSession {
        public final String codeVerifier;
        public final String codeChallenge;
        public final String codeChallengeMethod;
        public final String state;
        public final String scope;

        PkceSession(String codeVerifier, String codeChallenge, String state) {
            this.codeVerifier = codeVerifier;
            this.codeChallenge = codeChallenge;
            this.codeChallengeMethod = "S256";
            this.state = state;
            this.scope = DRIVE_FILE_SCOPE;
        }
    }

    private final DeviceIdentity identity;
    private final Object pairingLock = new Object();
    private boolean pairingInProgress = false;
    private volatile String activePairingSessionToken = null;
    private volatile String pendingNickname = "";
    private volatile String pendingChallengeNonce = "";
    private volatile String sealedStateJson = null;
    private volatile WirelessDebuggingState wirelessState = WirelessDebuggingState.UNPAIRED;
    private volatile int wirelessLoopbackPort = -1;

    public ZeroPcPairingManager(DeviceIdentity identity) {
        if (identity == null) {
            throw new IllegalArgumentException("DeviceIdentity cannot be null");
        }
        this.identity = identity;
    }

    public DeviceIdentity getIdentity() {
        return identity;
    }

    public WirelessDebuggingState getWirelessDebuggingState() {
        return wirelessState;
    }

    public int getWirelessLoopbackPort() {
        return wirelessLoopbackPort;
    }

    public boolean isPairingInProgress() {
        synchronized (pairingLock) {
            return pairingInProgress;
        }
    }

    /**
     * Acquire the single-instance pairing session lock for `nickname`.
     * Rejects concurrent overlapping handshakes with `IllegalStateException("PAIRING_ALREADY_IN_PROGRESS")`.
     */
    public String beginPairingSession(String nickname) {
        String cleanNick = validateNickname(nickname);
        synchronized (pairingLock) {
            if (this.pairingInProgress) {
                throw new IllegalStateException("PAIRING_ALREADY_IN_PROGRESS");
            }
            String token = generateRandomHex(16);
            this.pairingInProgress = true;
            this.activePairingSessionToken = token;
            this.pendingNickname = cleanNick;
            this.pendingChallengeNonce = "";
            return token;
        }
    }

    /**
     * Release the single-instance pairing session lock (safe to call in `finally:`).
     * Prevents a mismatched token from unlocking an active session owned by another caller.
     */
    public void endPairingSession(String token) {
        synchronized (pairingLock) {
            if (!this.pairingInProgress) {
                return;
            }
            String active = this.activePairingSessionToken;
            if (token == null || active == null || !constantTimeEquals(active, token)) {
                throw new SecurityException("PAIRING_SESSION_TOKEN_MISMATCH");
            }
            this.activePairingSessionToken = null;
            this.pendingNickname = "";
            this.pendingChallengeNonce = "";
            this.pairingInProgress = false;
        }
    }

    /**
     * Provision or load hardware-backed NIST P-256 identity via reflective AndroidKeyStore
     * (StrongBox -> TEE fallback), falling back cleanly to standard JCA EC key generation on JDK 17.
     */
    public static DeviceIdentity generateOrLoadDeviceIdentity(String alias) throws Exception {
        String targetAlias = (alias == null || alias.trim().isEmpty()) ? DEFAULT_KEY_ALIAS : alias.trim();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(targetAlias)) {
                java.security.cert.Certificate cert = ks.getCertificate(targetAlias);
                KeyStore.Entry entry = ks.getEntry(targetAlias, null);
                if (cert != null && entry instanceof KeyStore.PrivateKeyEntry) {
                    return new DeviceIdentity(
                            targetAlias,
                            cert.getPublicKey(),
                            ((KeyStore.PrivateKeyEntry) entry).getPrivateKey(),
                            true
                    );
                }
            }
            KeyPair kp = tryReflectiveAndroidKeyStoreKeyPair(targetAlias, true);
            if (kp == null) {
                kp = tryReflectiveAndroidKeyStoreKeyPair(targetAlias, false);
            }
            if (kp != null) {
                return new DeviceIdentity(targetAlias, kp.getPublic(), kp.getPrivate(), true);
            }
        } catch (Throwable ignoredOnDesktopJvm) {
            // Pure JDK 17 environment without AndroidKeyStore provider
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        return new DeviceIdentity(targetAlias, kp.getPublic(), kp.getPrivate(), false);
    }

    private static KeyPair tryReflectiveAndroidKeyStoreKeyPair(String alias, boolean strongBox) {
        try {
            Class<?> kpClass = Class.forName("android.security.keystore.KeyProperties");
            int purposeSign = kpClass.getField("PURPOSE_SIGN").getInt(null);
            int purposeVerify = kpClass.getField("PURPOSE_VERIFY").getInt(null);
            int purposes = purposeSign | purposeVerify;
            try {
                purposes |= kpClass.getField("PURPOSE_AGREE_KEY").getInt(null);
            } catch (NoSuchFieldException ignored) {
            }
            String digestSha256 = (String) kpClass.getField("DIGEST_SHA256").get(null);

            Class<?> builderClass = Class.forName("android.security.keystore.KeyGenParameterSpec$Builder");
            Constructor<?> ctor = builderClass.getConstructor(String.class, int.class);
            Object builder = ctor.newInstance(alias, purposes);

            Method setSpec = builderClass.getMethod("setAlgorithmParameterSpec", AlgorithmParameterSpec.class);
            setSpec.invoke(builder, new ECGenParameterSpec("secp256r1"));

            Method setDigests = builderClass.getMethod("setDigests", String[].class);
            setDigests.invoke(builder, (Object) new String[]{digestSha256});

            if (strongBox) {
                Method setSb = builderClass.getMethod("setIsStrongBoxBacked", boolean.class);
                setSb.invoke(builder, true);
            }

            Method build = builderClass.getMethod("build");
            AlgorithmParameterSpec spec = (AlgorithmParameterSpec) build.invoke(builder);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            kpg.initialize(spec);
            return kpg.generateKeyPair();
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Validate device nickname strictly against `^[a-z0-9][a-z0-9_-]{1,23}$`.
     */
    public static final String DUAL_SLOT_QR_SCHEMA = "chaos-dual-slot-qr/v4";

    public static Map<String, Object> encodeDualSlotQrPayload(
            String mobileSpkiB64,
            String workstationSpkiB64,
            String mobileNickname,
            String workstationNickname
    ) {
        byte[] mobileRaw = decodeSpki(mobileSpkiB64, 65);
        byte[] workRaw = decodeSpki(workstationSpkiB64, 32);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("schema", DUAL_SLOT_QR_SCHEMA);
        out.put("mobile_nickname", validateNickname(mobileNickname));
        out.put("workstation_nickname", validateNickname(workstationNickname));
        out.put("mobile_spki_b64", mobileSpkiB64.trim());
        out.put("workstation_spki_b64", workstationSpkiB64.trim());
        out.put("mobile_spki_sha256", sha256Hex(mobileRaw));
        out.put("workstation_spki_sha256", sha256Hex(workRaw));
        out.put("max_approvals", 1);
        return out;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> validateDualSlotQrPayload(Map<String, Object> payload) {
        if (payload == null || !DUAL_SLOT_QR_SCHEMA.equals(String.valueOf(payload.get("schema")))) {
            throw new SecurityException("QR_SCHEMA_INVALID: dual-slot QR schema mismatch");
        }
        Map<String, Object> encoded = encodeDualSlotQrPayload(
                String.valueOf(payload.get("mobile_spki_b64")),
                String.valueOf(payload.get("workstation_spki_b64")),
                String.valueOf(payload.get("mobile_nickname")),
                String.valueOf(payload.get("workstation_nickname"))
        );
        if (!encoded.get("mobile_spki_sha256").equals(String.valueOf(payload.get("mobile_spki_sha256")))) {
            throw new SecurityException("SPKI_INVALID: mobile SPKI digest mismatch");
        }
        if (!encoded.get("workstation_spki_sha256").equals(String.valueOf(payload.get("workstation_spki_sha256")))) {
            throw new SecurityException("SPKI_INVALID: workstation SPKI digest mismatch");
        }
        String blob = String.valueOf(payload).toLowerCase(Locale.ROOT);
        if (blob.contains("udid") || blob.contains("begin ")) {
            throw new SecurityException("QR_SECRET_LEAK: QR payload must not contain raw secrets or UDID");
        }
        return encoded;
    }

    private static byte[] decodeSpki(String b64, int minLen) {
        try {
            byte[] raw = Base64.getDecoder().decode(b64 == null ? "" : b64.trim());
            if (raw.length < minLen) {
                throw new SecurityException("SPKI_INVALID: dual-slot SPKI too short");
            }
            return raw;
        } catch (IllegalArgumentException ex) {
            throw new SecurityException("SPKI_INVALID: dual-slot SPKI is not valid Base64", ex);
        }
    }

    private static String sha256Hex(byte[] raw) {
        try {
            return SealedConfig.toLowerHex(MessageDigest.getInstance("SHA-256").digest(raw));
        } catch (Exception ex) {
            throw new SecurityException("SPKI_INVALID: SHA-256 unavailable", ex);
        }
    }

    public static String validateNickname(String nickname) {
        String clean = nickname == null ? "" : nickname.trim().toLowerCase(Locale.ROOT);
        if (!NICKNAME_PATTERN.matcher(clean).matches()) {
            throw new SecurityException(
                    "NICKNAME_INVALID: nickname must match ^[a-z0-9][a-z0-9_-]{1,23}$");
        }
        return clean;
    }

    /**
     * Generate RFC 7636 OAuth 2.0 PKCE (`S256`) code_verifier & SHA-256 code_challenge.
     */
    public static PkceSession generatePkceS256() throws Exception {
        SecureRandom rng = new SecureRandom();
        byte[] verifierEntropy = new byte[32];
        rng.nextBytes(verifierEntropy);
        String verifier = Base64.getUrlEncoder().withoutPadding().encodeToString(verifierEntropy);

        byte[] challengeDigest = MessageDigest.getInstance("SHA-256")
                .digest(verifier.getBytes(StandardCharsets.US_ASCII));
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(challengeDigest);

        byte[] stateBytes = new byte[16];
        rng.nextBytes(stateBytes);
        String state = SealedConfig.toLowerHex(stateBytes);
        return new PkceSession(verifier, challenge, state);
    }

    /**
     * Build an RFC 8252 / RFC 7636 OAuth 2.0 authorization URL locked strictly to `drive.file`.
     */
    public static String buildDriveFileAuthorizationUrl(
            String authEndpoint,
            String clientId,
            String redirectUri,
            PkceSession pkce
    ) {
        if (clientId == null || clientId.trim().isEmpty()) {
            throw new IllegalArgumentException("clientId required");
        }
        if (pkce == null || !"S256".equals(pkce.codeChallengeMethod)) {
            throw new SecurityException("PKCE_S256_REQUIRED: OAuth PKCE S256 session is mandatory");
        }
        String endpoint = (authEndpoint == null || authEndpoint.trim().isEmpty())
                ? "https://accounts.google.com/o/oauth2/v2/auth"
                : authEndpoint.trim();
        return endpoint
                + "?response_type=code"
                + "&client_id=" + urlEncode(clientId.trim())
                + "&redirect_uri=" + urlEncode(redirectUri.trim())
                + "&scope=" + urlEncode(DRIVE_FILE_SCOPE)
                + "&code_challenge=" + urlEncode(pkce.codeChallenge)
                + "&code_challenge_method=S256"
                + "&state=" + urlEncode(pkce.state);
    }

    /**
     * Enforce least-privilege OAuth scope firewall: ONLY `drive.file` (plus optional OIDC `openid`)
     * is permitted; broad `drive` or `drive.readonly` scopes are rejected fail-closed.
     */
    public static void validateGrantedScopes(String grantedScopeList) {
        if (grantedScopeList == null || grantedScopeList.trim().isEmpty()) {
            throw new SecurityException("OAUTH_SCOPE_FORBIDDEN: empty granted OAuth scope");
        }
        String[] tokens = grantedScopeList.trim().split("\\s+");
        boolean hasDriveFile = false;
        for (String raw : tokens) {
            String tok = raw.trim();
            if (tok.isEmpty()) continue;
            if (DRIVE_FILE_SCOPE.equals(tok)) {
                hasDriveFile = true;
            } else if ("openid".equals(tok)) {
                // Non-Drive minimal OIDC marker allowed if returned by Google token endpoint
            } else {
                throw new SecurityException(
                        "OAUTH_SCOPE_FORBIDDEN: excessive or disallowed OAuth scope '" + tok + "'");
            }
        }
        if (!hasDriveFile) {
            throw new SecurityException("OAUTH_SCOPE_FORBIDDEN: missing required scope " + DRIVE_FILE_SCOPE);
        }
    }

    /**
     * Enforce Single-Owner Google Drive folder isolation (`shared == false && ownedByMe == true`).
     */
    @SuppressWarnings("unchecked")
    public static void assertDriveFolderSingleOwner(String driveFolderMetaJson) {
        Object parsed = ShaftMcpMobileAdapter.MiniJson.parse(driveFolderMetaJson);
        if (!(parsed instanceof Map)) {
            throw new SecurityException("DRIVE_SHARED_FORBIDDEN: malformed folder metadata");
        }
        Map<String, Object> meta = (Map<String, Object>) parsed;
        if (Boolean.TRUE.equals(meta.get("shared"))) {
            throw new SecurityException("DRIVE_SHARED_FORBIDDEN: Drive folder has shared=true");
        }
        if (Boolean.FALSE.equals(meta.get("ownedByMe"))) {
            throw new SecurityException("DRIVE_SHARED_FORBIDDEN: Drive folder has ownedByMe=false");
        }
        Object permsObj = meta.get("permissions");
        if (permsObj instanceof List) {
            for (Object item : (List<?>) permsObj) {
                if (!(item instanceof Map)) continue;
                Map<String, Object> perm = (Map<String, Object>) item;
                String ptype = String.valueOf(perm.getOrDefault("type", "")).trim().toLowerCase(Locale.ROOT);
                String prole = String.valueOf(perm.getOrDefault("role", "")).trim().toLowerCase(Locale.ROOT);
                if ("anyone".equals(ptype) || "anyonewithlink".equals(ptype)
                        || "domain".equals(ptype) || "group".equals(ptype)
                        || !"owner".equals(prole)) {
                    throw new SecurityException(
                            "DRIVE_SHARED_FORBIDDEN: non-owner Drive permission (" + ptype + "/" + prole + ") rejected");
                }
            }
        }
    }

    /**
     * Build & sign a PC-free mobile pairing request descriptor (`chaos-zero-pc-pairing-request/v3`)
     * for upload into the owner's private `drive.file`-scoped ChaosControl folder.
     */
    public String buildSignedPairingDescriptor(
            String nickname,
            long issuedAtMs,
            String challengeNonce
    ) throws Exception {
        String cleanNick = validateNickname(nickname);
        String nonce = (challengeNonce == null || challengeNonce.trim().isEmpty())
                ? generateRandomHex(16)
                : challengeNonce.trim();

        Map<String, Object> core = new TreeMap<>();
        core.put("challenge_nonce", nonce);
        core.put("device_spki_b64", identity.spkiB64);
        core.put("device_spki_sha256", identity.spkiSha256);
        core.put("issued_at_ms", issuedAtMs);
        core.put("nickname", cleanNick);
        core.put("platform", "android");
        core.put("schema", PAIRING_REQ_SCHEMA);
        core.put("slot", "mobile");

        byte[] canonicalBytes = ShaftMcpMobileAdapter.MiniJson.canonicalize(core)
                .getBytes(StandardCharsets.UTF_8);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(identity.privateKey);
        sig.update(REQ_SIG_PREFIX);
        sig.update(canonicalBytes);
        String sigB64 = Base64.getEncoder().encodeToString(sig.sign());

        synchronized (pairingLock) {
            this.pendingNickname = cleanNick;
            this.pendingChallengeNonce = nonce;
        }

        Map<String, Object> full = new LinkedHashMap<>(core);
        full.put("device_sig_b64", sigB64);
        return ShaftMcpMobileAdapter.MiniJson.stringify(full, true);
    }

    /**
     * Fail-closed admission guard before Zero-PC owner counter-signature completes (`EX_CONFIG(78)`).
     */
    public void assertPairedOrThrow(byte[] localHmacSealKey) {
        if (sealedStateJson == null || sealedStateJson.isEmpty()) {
            throw new SecurityException(
                    "EX_CONFIG(78): Zero-PC owner handshake incomplete — refusing execution");
        }
        verifySealedState(sealedStateJson, localHmacSealKey);
    }

    /**
     * Verify owner counter-signed pairing acknowledgement (`chaos-zero-pc-pairing-ack/v3`),
     * bind `(owner_pub_spki_b64, owner_hash, nickname, device_spki_sha256, challenge_nonce)`,
     * and persist an HMAC-SHA256-sealed local state document.
     */
    @SuppressWarnings("unchecked")
    public String completeZeroPcHandshake(
            String ownerAckJson,
            String expectedOwnerSpkiSha256OrEmpty,
            byte[] localHmacSealKey,
            long nowMs
    ) {
        if (localHmacSealKey == null || localHmacSealKey.length < 32) {
            throw new SecurityException("KEY_INVALID: 256-bit localHmacSealKey required");
        }
        Object parsed = ShaftMcpMobileAdapter.MiniJson.parse(ownerAckJson);
        if (!(parsed instanceof Map)) {
            throw new SecurityException("HANDSHAKE_MALFORMED: owner ack must be a JSON object");
        }
        Map<String, Object> ack = (Map<String, Object>) parsed;
        if (!PAIRING_ACK_SCHEMA.equals(ack.get("schema"))) {
            throw new SecurityException("HANDSHAKE_MALFORMED: unexpected pairing ack schema");
        }

        String ackNick = String.valueOf(ack.getOrDefault("nickname", "")).trim().toLowerCase(Locale.ROOT);
        String ackSlot = String.valueOf(ack.getOrDefault("slot", "")).trim().toLowerCase(Locale.ROOT);
        String ackDevSpki = String.valueOf(ack.getOrDefault("device_spki_sha256", "")).trim().toLowerCase(Locale.ROOT);
        String ackNonce = String.valueOf(ack.getOrDefault("challenge_nonce", "")).trim();
        String ownerPubB64 = String.valueOf(ack.getOrDefault("owner_pub_spki_b64", "")).trim();
        String ownerKid = String.valueOf(ack.getOrDefault("owner_spki_sha256", "")).trim().toLowerCase(Locale.ROOT);
        String ownerHash = String.valueOf(ack.getOrDefault("owner_hash", "")).trim().toLowerCase(Locale.ROOT);
        String ownerSigB64 = String.valueOf(ack.getOrDefault("owner_sig_b64", "")).trim();
        long issuedAtMs = ((Number) ack.get("issued_at_ms")).longValue();
        long expiresAtMs = ((Number) ack.get("expires_at_ms")).longValue();

        if (!"mobile".equals(ackSlot)) {
            throw new SecurityException("HANDSHAKE_REJECTED: ack slot must be 'mobile'");
        }
        final String expectedNick;
        final String expectedNonce;
        synchronized (pairingLock) {
            expectedNick = this.pendingNickname;
            expectedNonce = this.pendingChallengeNonce;
        }
        if (expectedNick.isEmpty() || !constantTimeEquals(expectedNick, ackNick)) {
            throw new SecurityException("HANDSHAKE_REJECTED: nickname mismatch against pending request");
        }
        if (!constantTimeEquals(identity.spkiSha256, ackDevSpki)) {
            throw new SecurityException("HANDSHAKE_REJECTED: device_spki_sha256 mismatch");
        }
        if (expectedNonce.isEmpty() || !constantTimeEquals(expectedNonce, ackNonce)) {
            throw new SecurityException("HANDSHAKE_REJECTED: challenge_nonce mismatch");
        }
        if (nowMs > expiresAtMs || issuedAtMs > nowMs + 30_000L || expiresAtMs <= issuedAtMs) {
            throw new SecurityException("TTL_EXPIRED: owner pairing acknowledgement expired");
        }

        final byte[] ownerSpkiDer;
        final String computedOwnerKid;
        try {
            ownerSpkiDer = Base64.getDecoder().decode(ownerPubB64);
            computedOwnerKid = SealedConfig.toLowerHex(
                    MessageDigest.getInstance("SHA-256").digest(ownerSpkiDer));
        } catch (Exception e) {
            throw new SecurityException("SPKI_INVALID: invalid owner_pub_spki_b64", e);
        }
        if (!constantTimeEquals(computedOwnerKid, ownerKid)) {
            throw new SecurityException("KID_MISMATCH: owner_spki_sha256 does not match owner_pub_spki_b64");
        }
        if (expectedOwnerSpkiSha256OrEmpty != null && !expectedOwnerSpkiSha256OrEmpty.trim().isEmpty()) {
            String pinned = expectedOwnerSpkiSha256OrEmpty.trim().toLowerCase(Locale.ROOT);
            if (!constantTimeEquals(pinned, computedOwnerKid)) {
                throw new SecurityException("KID_MISMATCH: owner SPKI does not match pinned owner key ID");
            }
        }

        Map<String, Object> unsignedAck = new TreeMap<>(ack);
        unsignedAck.remove("owner_sig_b64");
        byte[] canonicalAck = ShaftMcpMobileAdapter.MiniJson.canonicalize(unsignedAck)
                .getBytes(StandardCharsets.UTF_8);

        try {
            PublicKey ownerPub = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(ownerSpkiDer));
            Signature sig = Signature.getInstance("SHA256withECDSA");
            sig.initVerify(ownerPub);
            sig.update(ACK_SIG_PREFIX);
            sig.update(canonicalAck);
            if (!sig.verify(Base64.getDecoder().decode(ownerSigB64))) {
                throw new SecurityException("SIGNATURE_INVALID: owner ECDSA P-256 signature rejected");
            }
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("SIGNATURE_INVALID: failed verifying owner signature", e);
        }

        Map<String, Object> stateCore = new TreeMap<>();
        stateCore.put("device_spki_sha256", identity.spkiSha256);
        stateCore.put("nickname", ackNick);
        stateCore.put("owner_hash", ownerHash);
        stateCore.put("owner_pub_spki_b64", ownerPubB64);
        stateCore.put("owner_spki_sha256", computedOwnerKid);
        stateCore.put("paired_at_ms", nowMs);
        stateCore.put("queue_subpath", String.valueOf(ack.get("queue_subpath")));
        stateCore.put("results_subpath", String.valueOf(ack.get("results_subpath")));
        stateCore.put("schema", SEALED_STATE_SCHEMA);
        stateCore.put("slot", "mobile");

        String hmacHex = computeStateHmacHex(stateCore, localHmacSealKey);
        Map<String, Object> sealedDoc = new TreeMap<>(stateCore);
        sealedDoc.put("seal_hmac_sha256", hmacHex);

        this.sealedStateJson = ShaftMcpMobileAdapter.MiniJson.canonicalize(sealedDoc);
        return this.sealedStateJson;
    }

    /**
     * Verify HMAC-SHA256 integrity of a locally persisted Zero-PC pairing state JSON (`EX_CONFIG(78)`).
     */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> verifySealedState(String rawStateJson, byte[] localHmacSealKey) {
        if (rawStateJson == null || rawStateJson.trim().isEmpty()) {
            throw new SecurityException("EX_CONFIG(78): missing Zero-PC sealed pairing state");
        }
        if (localHmacSealKey == null || localHmacSealKey.length < 32) {
            throw new SecurityException("EX_CONFIG(78): invalid Zero-PC local HMAC seal key");
        }
        Object parsed;
        try {
            parsed = ShaftMcpMobileAdapter.MiniJson.parse(rawStateJson);
        } catch (Exception e) {
            throw new SecurityException("EX_CONFIG(78): malformed Zero-PC sealed pairing state", e);
        }
        if (!(parsed instanceof Map)) {
            throw new SecurityException("EX_CONFIG(78): sealed pairing state must be an object");
        }
        Map<String, Object> doc = new TreeMap<>((Map<String, Object>) parsed);
        Object gotHmacObj = doc.remove("seal_hmac_sha256");
        String gotHmac = gotHmacObj == null ? "" : String.valueOf(gotHmacObj).trim().toLowerCase(Locale.ROOT);
        if (!SEALED_STATE_SCHEMA.equals(doc.get("schema")) || gotHmac.length() != 64) {
            throw new SecurityException("EX_CONFIG(78): invalid sealed state schema or HMAC");
        }
        String expectedHmac = computeStateHmacHex(doc, localHmacSealKey);
        if (!constantTimeEquals(expectedHmac, gotHmac)) {
            throw new SecurityException("EX_CONFIG(78): tampered Zero-PC sealed pairing state rejected");
        }
        return doc;
    }

    /**
     * Record Android 11+ (API 30+) on-device Wireless Debugging / Shizuku loopback elevation
     * without requiring a PC USB cable. Rejects any non-loopback host (`CWE-284`).
     */
    public void configureWirelessDebuggingLoopback(
            String host,
            int port,
            int androidSdkInt,
            boolean shizukuUid2000Bound
    ) {
        if (androidSdkInt < 30) {
            throw new SecurityException("WIRELESS_ADB_UNSUPPORTED_SDK: Android 11+ (API 30+) required");
        }
        String h = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        if (!Arrays.asList("127.0.0.1", "::1", "localhost").contains(h)) {
            throw new SecurityException(
                    "WIRELESS_ADB_NON_LOOPBACK_FORBIDDEN: Wireless Debugging pairing restricted to localhost");
        }
        if (port <= 0 || port > 65535) {
            throw new SecurityException("WIRELESS_ADB_PORT_INVALID: port out of range");
        }
        this.wirelessLoopbackPort = port;
        this.wirelessState = shizukuUid2000Bound
                ? WirelessDebuggingState.SHIZUKU_UID2000_ACTIVE
                : WirelessDebuggingState.LOOPBACK_PAIRING;
    }

    private static String computeStateHmacHex(Map<String, Object> unsignedState, byte[] key) {
        try {
            byte[] canonical = ShaftMcpMobileAdapter.MiniJson.canonicalize(unsignedState)
                    .getBytes(StandardCharsets.UTF_8);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(STATE_HMAC_PREFIX);
            byte[] digest = mac.doFinal(canonical);
            return SealedConfig.toLowerHex(digest);
        } catch (Exception e) {
            throw new SecurityException("HMAC_FAILED: failed sealing Zero-PC state", e);
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static String generateRandomHex(int numBytes) {
        byte[] b = new byte[numBytes];
        new SecureRandom().nextBytes(b);
        return SealedConfig.toLowerHex(b);
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
