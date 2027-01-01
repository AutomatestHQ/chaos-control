package org.automatest.chaoscontrol;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ArrayList;
import java.util.Set;
import java.util.TreeMap;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Fail-Closed Zero-Trust ChaosEnvelope v2 & v3 Verifier & Decryptor for Android 12-17+ & JDK 17.
 *
 * Security invariants:
 *   1. Reflective Hardware KeyStore StrongBox -> TEE fallback (zero hard `android.*` compile imports).
 *   2. Constant-time MessageDigest.isEqual comparison for kid, owner_hash, target device binding,
 *      canonical AAD, and `steps_sha256` batch approval lease digest.
 *   3. Strict TTL (0 < ttl <= 300_000 ms) and clock-skew (<= +30_000 ms) enforcement.
 *   4. Detached SHA256withECDSA signature check against pinned owner SPKI BEFORE AES-GCM
 *      decryption (Encrypt-then-Sign / AEAD-then-Sign).
 *   5. Bounded 512-slot replay-nonce ring buffer + per-session monotonic sequence guard.
 *   6. RFC 5869 HKDF-SHA256 per-envelope key derivation + AES/GCM/NoPadding (128-bit tag).
 *   7. Strict command allowlists: 12-command v2 allowlist + 33-command `shaft-mcp` mobile v3
 *      allowlist, rejecting desktop-only (`browser.*`, `desktop.*`, `cli.exec_scoped`) and shell
 *      commands fail-closed (`SLOT_CMD_FORBIDDEN` / `CWE78_CMD_REJECTED`).
 */
public final class ChaosEnvelopeVerifier {
    public static final int ENVELOPE_V = 2;
    public static final int ENVELOPE_V3 = 3;
    public static final String ENVELOPE_ALG = "ECDSA-P256+AES-256-GCM";
    public static final long MAX_TTL_MS = 300_000L;
    public static final long MAX_CAMPAIGN_TTL_MS = 900_000L;
    public static final long MAX_FUTURE_SKEW_MS = 30_000L;
    public static final int MAX_APPROVALS = 1;
    public static final int MAX_UPFRONT_APPROVALS = 1;
    public static final int MAX_DISCOVERY_GATE_APPROVALS = 1;
    public static final int MAX_EXECUTION_GATE_APPROVALS = 1;
    public static final int TOTAL_CAMPAIGN_APPROVALS_MAX = 2;
    public static final int MID_RUN_APPROVALS_ALLOWED = 0;
    public static final int POST_RUN_APPROVALS_ALLOWED = 0;
    public static final String UNKNOWN_NO_RETRY = "UNKNOWN_NO_RETRY";
    public static final Set<String> VALID_EXECUTION_SURFACES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("background", "foreground", "guide"))
    );
    public static final String CAMPAIGN_SCHEMA_VERSION = "3.2";
    public static final String PEER_STREAM_CERT_SCHEMA = "chaos-peer-stream-cert/v1";
    public static final String PEER_STREAM_CERT_SCHEMA_V2 = "chaos-peer-stream-cert/v2";
    public static final long MAX_PEER_STREAM_CERT_TTL_MS = 86_400_000L * 30L;
    public static final long MAX_STREAM_CERT_FUTURE_SKEW_MS = 60_000L;
    public static final long MAX_STREAM_POP_SKEW_MS = 120_000L;
    public static final int STREAM_POP_NONCE_CAPACITY = 1024;
    public static final Set<String> STREAM_CAPABILITY_ALLOWED_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "stream.start",
                    "stream.stop",
                    "stream.frame",
                    "stream.input",
                    "stream.status"
            ))
    );
    public static final Set<String> FILE_CAPABILITY_ALLOWED_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "file.list",
                    "file.upload.init",
                    "file.upload.chunk",
                    "file.upload.commit",
                    "file.download.init",
                    "file.download.chunk",
                    "file.download.verify",
                    "file.cancel"
            ))
    );
    public static final Set<String> PEER_CAPABILITY_ALLOWED_OPS_V2 = Collections.unmodifiableSet(
            createPeerCapabilityAllowedOpsV2()
    );

    private static Set<String> createPeerCapabilityAllowedOpsV2() {
        Set<String> s = new HashSet<>(STREAM_CAPABILITY_ALLOWED_OPS);
        s.addAll(FILE_CAPABILITY_ALLOWED_OPS);
        return s;
    }

    public static Set<String> allowedOpsForPeerCertSchema(String schema) {
        if (PEER_STREAM_CERT_SCHEMA.equals(schema)) {
            return STREAM_CAPABILITY_ALLOWED_OPS;
        }
        if (PEER_STREAM_CERT_SCHEMA_V2.equals(schema)) {
            return PEER_CAPABILITY_ALLOWED_OPS_V2;
        }
        return null;
    }

    static boolean certGrantsOp(JSONObject cert, String requiredOp) {
        if (cert == null || requiredOp == null || requiredOp.isEmpty()) {
            return false;
        }
        try {
            Map<String, Object> certMap = parseJsonObjectMap(cert);
            Object schemaRaw = certMap.get("schema");
            String schema = (schemaRaw instanceof String) ? (String) schemaRaw : "";
            Set<String> schemaPermitted = allowedOpsForPeerCertSchema(schema);
            if (schemaPermitted == null || !schemaPermitted.contains(requiredOp)) {
                return false;
            }
            List<String> allowedOps = safeStringList(certMap, "allowed_ops");
            if (allowedOps == null || allowedOps.isEmpty()) {
                return false;
            }
            boolean found = false;
            for (int i = 0; i < allowedOps.size(); i++) {
                String op = allowedOps.get(i);
                if (!schemaPermitted.contains(op)) {
                    return false;
                }
                if (requiredOp.equals(op)) {
                    found = true;
                }
            }
            return found;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static boolean certGrantsAllFileTransferOps(JSONObject cert) {
        if (cert == null) {
            return false;
        }
        try {
            Map<String, Object> certMap = parseJsonObjectMap(cert);
            Object schemaRaw = certMap.get("schema");
            if (!PEER_STREAM_CERT_SCHEMA_V2.equals(schemaRaw)) {
                return false;
            }
            for (String required : FILE_CAPABILITY_ALLOWED_OPS) {
                if (!certGrantsOp(cert, required)) {
                    return false;
                }
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }
    private static final Object STREAM_POP_REPLAY_LOCK = new Object();
    private static final LinkedHashMap<String, Long> STREAM_POP_NONCE_CACHE =
            new LinkedHashMap<String, Long>(STREAM_POP_NONCE_CAPACITY, 0.75f, false);
    public static final double MIN_SCROLL_SWIPE_DIST_PX = SwipeValidator.MIN_SCROLL_SWIPE_DIST_PX;
    public static final long MIN_SCROLL_SWIPE_DURATION_MS = SwipeValidator.MIN_SCROLL_SWIPE_DURATION_MS;
    public static final String KEYSTORE_ALIAS_DEVICE_EC = "chaos_control_device_p256_v2";

    private static final byte[] SIG_DOMAIN_PREFIX =
            "ChaosEnvelope-v2-SIG\u0000".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HKDF_INFO_PREFIX =
            "ChaosEnvelope-v2-AES256GCM|".getBytes(StandardCharsets.UTF_8);

    private static final byte[] SIG_DOMAIN_PREFIX_V3 =
            "ChaosEnvelope-v3-SIG\u0000".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] HKDF_INFO_PREFIX_V3 =
            "ChaosEnvelope-v3-AES256GCM|".getBytes(StandardCharsets.UTF_8);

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

    public static final Set<String> DESKTOP_ONLY_V3_COMMANDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "browser.act",
                    "browser.close",
                    "browser.dom",
                    "browser.navigate",
                    "browser.open",
                    "browser.screenshot",
                    "browser.storage_load",
                    "browser.storage_save",
                    "browser.tabs",
                    "browser.trace_start",
                    "browser.trace_stop",
                    "browser.upload_file",
                    "browser.wait_for",
                    "cli.exec_scoped",
                    "codegraph.explore",
                    "desktop.act",
                    "desktop.act_background",
                    "desktop.capture_look",
                    "desktop.capture_mark",
                    "desktop.capture_start",
                    "desktop.capture_status",
                    "desktop.capture_stop",
                    "desktop.capture_trim",
                    "desktop.focus_window",
                    "desktop.gpu_readiness",
                    "desktop.guide_annotate",
                    "desktop.nle_batch",
                    "desktop.observe",
                    "desktop.readiness",
                    "desktop.reconcile_fingerprint",
                    "desktop.window_list",
                    "github.issue_batch",
                    "github.repo_metadata",
                    "memfs.recompile",
                    "mirror.frame",
                    "mirror.input",
                    "mirror.start",
                    "mirror.status",
                    "mirror.stop",
                    "otel.loop_halt",
                    "overlay.annotate",
                    "shaft.call_tool",
                    "shaft.describe_tool",
                    "shaft.find_tools",
                    "shaft.list_toolsets",
                    "subordinate.cancel",
                    "terminal.capture",
                    "terminal.close",
                    "terminal.launch_headed",
                    "terminal.send",
                    "terminal.state",
                    "vault.enter_pin",
                    "vault.fill",
                    "workspace.shadow_restore"
            ))
    );

    public static final Set<String> ALLOWED_V3_MOBILE_COMMANDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "app.deeplink",
                    "app.launch",
                    "clipboard.set",
                    "deeplink",
                    "device.capabilities",
                    "device.guide",
                    "guide.annotate",
                    "guide.clear",
                    "key",
                    "launch",
                    "ping",
                    "screenshot",
                    "session.close",
                    "session.open",
                    "start_bg",
                    "stop_bg",
                    "stream.frame",
                    "stream.input",
                    "stream.start",
                    "stream.status",
                    "stream.stop",
                    "swipe",
                    "tap",
                    "tree",
                    "type",
                    "ui.assert_header",
                    "ui.double_tap",
                    "ui.drag",
                    "ui.if_present_tap",
                    "ui.key",
                    "ui.long_press",
                    "ui.observe_state",
                    "ui.paste_text",
                    "ui.rehydrate_observation",
                    "ui.replace_text",
                    "ui.screenshot",
                    "ui.scroll_until_visible",
                    "ui.swipe",
                    "ui.tap",
                    "ui.tree",
                    "ui.type",
                    "ui.wait_idle",
                    "ui.wait_ms",
                    "ui.wait_tree_settle",
                    "vr.copilot.pause",
                    "vr.copilot.rest_sanctuary",
                    "vr.copilot.status",
                    "wait_ms"
            ))
    );

    public static final Set<String> PHASE0_READONLY_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "app.launch",
                    "device.capabilities",
                    "device.guide",
                    "launch",
                    "ping",
                    "screenshot",
                    "session.close",
                    "session.open",
                    "start_bg",
                    "stop_bg",
                    "stream.frame",
                    "stream.status",
                    "stream.stop",
                    "swipe",
                    "tree",
                    "ui.assert_header",
                    "ui.observe_state",
                    "ui.rehydrate_observation",
                    "ui.screenshot",
                    "ui.scroll_until_visible",
                    "ui.swipe",
                    "ui.tree",
                    "ui.wait_idle",
                    "ui.wait_ms",
                    "ui.wait_tree_settle",
                    "vr.copilot.status",
                    "wait_ms"
            ))
    );

    /**
     * Desktop-only read-only metadata matching security/chaos_crypto.py DESKTOP_READONLY_EXTRA_OPS.
     * Intentionally excluded from PHASE0_READONLY_OPS so mobile always fails closed on desktop ops.
     */
    public static final Set<String> DESKTOP_READONLY_EXTRA_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "desktop.window_list",
                    "desktop.readiness",
                    "desktop.observe",
                    "desktop.gpu_readiness",
                    "desktop.reconcile_fingerprint",
                    "desktop.capture_status",
                    "codegraph.explore",
                    "browser.open",
                    "browser.tabs",
                    "browser.dom",
                    "browser.screenshot",
                    "browser.wait_for",
                    "browser.close",
                    "shaft.list_toolsets",
                    "shaft.find_tools",
                    "shaft.describe_tool"
            ))
    );

    public static final Set<String> MUTATING_OPS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "app.deeplink",
                    "browser.act",
                    "browser.navigate",
                    "browser.storage_load",
                    "browser.storage_save",
                    "browser.trace_start",
                    "browser.trace_stop",
                    "browser.upload_file",
                    "cli.exec_scoped",
                    "clipboard.set",
                    "deeplink",
                    "desktop.act",
                    "desktop.act_background",
                    "desktop.capture_mark",
                    "desktop.capture_start",
                    "desktop.capture_stop",
                    "desktop.capture_trim",
                    "desktop.focus_window",
                    "desktop.guide_annotate",
                    "desktop.nle_batch",
                    "file.write",
                    "github.issue_batch",
                    "guide.annotate",
                    "guide.clear",
                    "key",
                    "keyevent",
                    "long_press",
                    "memfs.recompile",
                    "mirror.input",
                    "mirror.start",
                    "otel.loop_halt",
                    "overlay.annotate",
                    "shaft.call_tool",
                    "shell",
                    "stream.input",
                    "stream.start",
                    "subordinate.cancel",
                    "tap",
                    "terminal.close",
                    "terminal.launch_headed",
                    "terminal.send",
                    "type",
                    "ui.double_tap",
                    "ui.drag",
                    "ui.if_present_tap",
                    "ui.key",
                    "ui.long_press",
                    "ui.paste_text",
                    "ui.replace_text",
                    "ui.tap",
                    "ui.type",
                    "vault.enter_pin",
                    "vault.fill",
                    "vr.copilot.pause",
                    "vr.copilot.rest_sanctuary",
                    "workspace.shadow_restore"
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
    private final Map<String, CampaignBudgetRecord> activeCampaignBudgetCache;
    public static final int COMPLETED_CAMPAIGN_REPLAY_CAPACITY = 8192;
    private final LinkedHashMap<String, Long> completedCampaignReplayCache;

    private static final class CampaignBudgetRecord {
        final String planDigestSha256;
        final long expiresAtMs;
        final int maxWaves;
        int lastWaveIndex;
        final Set<Integer> seenWaves = new HashSet<>();

        CampaignBudgetRecord(String planDigestSha256, long expiresAtMs, int maxWaves) {
            this.planDigestSha256 = planDigestSha256;
            this.expiresAtMs = expiresAtMs;
            this.maxWaves = maxWaves;
            this.lastWaveIndex = 0;
        }
    }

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
        this.activeCampaignBudgetCache = new LinkedHashMap<String, CampaignBudgetRecord>(64, 0.75f, false);
        this.completedCampaignReplayCache = new LinkedHashMap<String, Long>(256, 0.75f, false);
    }

    public static boolean isChaosEnvelopeV2(JSONObject obj) {
        if (obj == null) return false;
        return (obj.optInt("v", 0) == ENVELOPE_V || "2.0".equals(obj.optString("version", "")))
                && ENVELOPE_ALG.equals(obj.optString("alg", ""))
                && obj.has("ciphertext_b64")
                && obj.has("sig_b64");
    }

    /**
     * Enforce monotonic generation_epoch permit against local user takeover.
     */
    public static void validateGenerationEpoch(long stepEpoch, long currentEpoch) {
        if (stepEpoch < currentEpoch) {
            throw new SecurityException(
                    "GENERATION_EPOCH_STALE: step generation_epoch=" + stepEpoch
                            + " invalidated by current epoch=" + currentEpoch);
        }
    }

    /**
     * Non-idempotent steps with uncertain transport outcomes MUST return UNKNOWN_NO_RETRY
     * rather than auto-retrying side effects.
     */
    public static String resolveRetryPolicy(boolean idempotent, boolean transportUncertain) {
        if (!idempotent && transportUncertain) {
            return UNKNOWN_NO_RETRY;
        }
        return transportUncertain ? "SAFE_RETRY" : "COMPLETED";
    }

    public static boolean isChaosEnvelopeV3(JSONObject obj) {
        if (obj == null) return false;
        return (obj.optInt("v", 0) == ENVELOPE_V3 || "3.0".equals(obj.optString("version", "")))
                && ENVELOPE_ALG.equals(obj.optString("alg", ""))
                && obj.has("ciphertext_b64")
                && obj.has("sig_b64")
                && obj.has("target_nickname")
                && obj.has("steps_sha256");
    }

    /**
     * Provision or load hardware-backed NIST P-256 device keypair in AndroidKeyStore via reflection,
     * preferring dedicated StrongBox HSM and falling back cleanly to hardware TEE (or JCA EC on JDK 17).
     */
    public static PublicKey ensureDeviceHardwareKey(String alias) throws Exception {
        String targetAlias = (alias == null || alias.trim().isEmpty()) ? KEYSTORE_ALIAS_DEVICE_EC : alias.trim();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(targetAlias)) {
                java.security.cert.Certificate cert = ks.getCertificate(targetAlias);
                if (cert != null) {
                    return cert.getPublicKey();
                }
            }
            try {
                return generateAndroidKeyStoreEcKeyReflective(targetAlias, true).getPublic();
            } catch (Throwable strongBoxUnavailable) {
                return generateAndroidKeyStoreEcKeyReflective(targetAlias, false).getPublic();
            }
        } catch (Throwable nonAndroidRuntime) {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            return kpg.generateKeyPair().getPublic();
        }
    }

    private static KeyPair generateAndroidKeyStoreEcKeyReflective(String alias, boolean strongBox) throws Exception {
        Class<?> kpClass = Class.forName("android.security.keystore.KeyProperties");
        int purposes = kpClass.getField("PURPOSE_SIGN").getInt(null)
                | kpClass.getField("PURPOSE_VERIFY").getInt(null);
        try {
            purposes |= kpClass.getField("PURPOSE_AGREE_KEY").getInt(null);
        } catch (NoSuchFieldException ignored) {
        }
        String digestSha256 = (String) kpClass.getField("DIGEST_SHA256").get(null);
        String keyAlgEc = (String) kpClass.getField("KEY_ALGORITHM_EC").get(null);

        Class<?> builderClass = Class.forName("android.security.keystore.KeyGenParameterSpec$Builder");
        Constructor<?> ctor = builderClass.getConstructor(String.class, int.class);
        Object builder = ctor.newInstance(alias, purposes);
        builderClass.getMethod("setAlgorithmParameterSpec", AlgorithmParameterSpec.class)
                .invoke(builder, new ECGenParameterSpec("secp256r1"));
        builderClass.getMethod("setDigests", String[].class)
                .invoke(builder, (Object) new String[]{digestSha256});
        if (strongBox) {
            builderClass.getMethod("setIsStrongBoxBacked", boolean.class).invoke(builder, true);
        }
        AlgorithmParameterSpec spec = (AlgorithmParameterSpec) builderClass.getMethod("build").invoke(builder);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance(keyAlgEc, "AndroidKeyStore");
        kpg.initialize(spec);
        return kpg.generateKeyPair();
    }

    public JSONObject openAndVerify(JSONObject envelope, byte[] e2eeMasterKey) {
        return openAndVerify(envelope, e2eeMasterKey, null, System.currentTimeMillis());
    }

    public JSONObject openAndVerify(JSONObject envelope, byte[] e2eeMasterKey, long nowMs) {
        return openAndVerify(envelope, e2eeMasterKey, null, nowMs);
    }

    public JSONObject openAndVerify(JSONObject envelope, byte[] e2eeMasterKey, String expectedNickname) {
        return openAndVerify(envelope, e2eeMasterKey, expectedNickname, System.currentTimeMillis());
    }

    /**
     * Execute 5-stage fail-closed ChaosEnvelope v2 verification and return inner task JSONObject.
     * When {@code target_nickname} is present (outer or inner), enforces constant-time match
     * against {@code expectedNickname} (or {@link SealedConfig#DEVICE_NICKNAME}).
     */
    public JSONObject openAndVerify(
            JSONObject envelope,
            byte[] e2eeMasterKey,
            String expectedNickname,
            long nowMs
    ) {
        assertConfiguredOrThrow();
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

        final byte[] ownerSpkiDer = decodePinnedOwnerSpki();
        final String expectedKid = computeSha256Hex(ownerSpkiDer);

        String gotKid = envelope.optString("kid", "").trim().toLowerCase(Locale.ROOT);
        if (gotKid.isEmpty() || !constantTimeEqualsAscii(expectedKid, gotKid)) {
            throw new SecurityException("KID_MISMATCH: envelope key ID does not match pinned owner SPKI");
        }

        String gotOwnerHash = envelope.optString("owner_hash", "").trim().toLowerCase(Locale.ROOT);
        if (gotOwnerHash.isEmpty() || !constantTimeEqualsAscii(expectedOwnerHash, gotOwnerHash)) {
            throw new SecurityException("OWNER_HASH_MISMATCH: owner identity digest mismatch");
        }

        final String effectiveExpectedNick = (expectedNickname != null && !expectedNickname.trim().isEmpty())
                ? expectedNickname.trim().toLowerCase(Locale.ROOT)
                : (SealedConfig.DEVICE_NICKNAME == null ? "" : SealedConfig.DEVICE_NICKNAME.trim().toLowerCase(Locale.ROOT));
        boolean outerTargetPresent = false;
        String outerTargetNick = "";
        if (envelope.has("target_nickname") && !isJsonNull(envelope, "target_nickname")) {
            outerTargetNick = envelope.optString("target_nickname", "").trim().toLowerCase(Locale.ROOT);
            outerTargetPresent = true;
            if (outerTargetNick.isEmpty()
                    || effectiveExpectedNick.isEmpty()
                    || !constantTimeEqualsAscii(effectiveExpectedNick, outerTargetNick)) {
                throw new SecurityException("TARGET_DEVICE_MISMATCH: v2 envelope target_nickname mismatch");
            }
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

        validateTtlAndSkew(issuedAtMs, expiresAtMs, nowMs);

        byte[] transcript = buildSignatureTranscript(SIG_DOMAIN_PREFIX, aadBytes, ivBytes, ciphertext, tagBytes);
        if (!verifyEcdsaSignature(ownerSpkiDer, transcript, sigDer)) {
            throw new SecurityException("SIGNATURE_INVALID: ECDSA P-256 signature rejected before decryption");
        }

        final String replaySessionKey = effectiveExpectedNick.isEmpty()
                ? sessionId
                : (effectiveExpectedNick + "|" + sessionId);
        synchronized (replayLock) {
            checkReplayLocked(nonceB64, replaySessionKey, seq);

            final JSONObject taskObj;
            try {
                byte[] perEnvelopeKey = hkdfSha256(
                        e2eeMasterKey,
                        nonceBytes,
                        concat(HKDF_INFO_PREFIX, taskId.getBytes(StandardCharsets.UTF_8)),
                        32
                );
                byte[] plainBytes = decryptAes256Gcm(perEnvelopeKey, ivBytes, aadBytes, ciphertext, tagBytes);
                Arrays.fill(perEnvelopeKey, (byte) 0);
                taskObj = new JSONObject(new String(plainBytes, StandardCharsets.UTF_8));
            } catch (SecurityException se) {
                throw se;
            } catch (Exception e) {
                throw new SecurityException("GCM_AUTH_FAILED: AES-256-GCM decryption failed", e);
            }

            boolean innerTargetPresent = false;
            if (taskObj.has("target_nickname") && !isJsonNull(taskObj, "target_nickname")) {
                String innerTargetNick = taskObj.optString("target_nickname", "").trim().toLowerCase(Locale.ROOT);
                innerTargetPresent = true;
                if (innerTargetNick.isEmpty()
                        || effectiveExpectedNick.isEmpty()
                        || !constantTimeEqualsAscii(effectiveExpectedNick, innerTargetNick)) {
                    throw new SecurityException("TARGET_DEVICE_MISMATCH: v2 inner target_nickname mismatch");
                }
                if (outerTargetPresent && !constantTimeEqualsAscii(outerTargetNick, innerTargetNick)) {
                    throw new SecurityException("TARGET_DEVICE_MISMATCH: v2 outer/inner target_nickname mismatch");
                }
            }
            if (outerTargetPresent && !innerTargetPresent) {
                throw new SecurityException("TARGET_DEVICE_MISMATCH: v2 outer target_nickname must be authenticated inside plaintext");
            }

            validateAllowlistedCommands(taskObj);
            commitReplayLocked(nonceB64, replaySessionKey, seq);
            return taskObj;
        }
    }

    /**
     * Distinguishes JSON {@code null} from the literal string {@code "null"} across both
     * Android {@code org.json.JSONObject} (via {@code isNull}) and minimal JDK test stubs.
     */
    private static boolean isJsonNull(JSONObject obj, String key) {
        if (obj == null || !obj.has(key)) {
            return true;
        }
        try {
            java.lang.reflect.Method m = obj.getClass().getMethod("isNull", String.class);
            return Boolean.TRUE.equals(m.invoke(obj, key));
        } catch (NoSuchMethodException e) {
            return "\u0000".equals(obj.optString(key, "\u0000"));
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * ChaosEnvelope v3 verification & authenticated decryption (`JSONObject` overload for Android runtime).
     */
    public JSONObject verifyAndOpenV3(
            JSONObject envelope,
            byte[] e2eeMasterKey,
            String expectedNickname,
            String expectedDeviceSpkiSha256,
            long nowMs
    ) {
        if (envelope == null) {
            throw new SecurityException("ENVELOPE_MALFORMED: null v3 envelope");
        }
        String decryptedJson = verifyAndOpenV3Json(
                envelope.toString(),
                e2eeMasterKey,
                expectedNickname,
                expectedDeviceSpkiSha256,
                nowMs
        );
        try {
            return new JSONObject(decryptedJson);
        } catch (Exception e) {
            throw new SecurityException("PAYLOAD_INVALID: failed constructing JSONObject from decrypted v3 payload", e);
        }
    }

    /**
     * Pure-String ChaosEnvelope v3 verification & authenticated decryption (zero `org.json` dependency at runtime).
     * Enforces `expectedNickname`, `"mobile"` slot, `expectedDeviceSpkiSha256`, `steps_sha256`,
     * and rejects desktop-only commands (`SLOT_CMD_FORBIDDEN`) on Android.
     */
    @SuppressWarnings("unchecked")
    public String verifyAndOpenV3Json(
            String rawEnvelopeJson,
            byte[] e2eeMasterKey,
            String expectedNickname,
            String expectedDeviceSpkiSha256,
            long nowMs
    ) {
        if (rawEnvelopeJson == null || rawEnvelopeJson.trim().isEmpty()) {
            throw new SecurityException("ENVELOPE_MALFORMED: empty v3 envelope JSON");
        }
        final Map<String, Object> env;
        try {
            Object parsed = VerifierJson.parse(rawEnvelopeJson);
            if (!(parsed instanceof Map)) {
                throw new SecurityException("ENVELOPE_MALFORMED: envelope must be a JSON object");
            }
            env = (Map<String, Object>) parsed;
        } catch (SecurityException se) {
            throw se;
        } catch (Exception e) {
            throw new SecurityException("ENVELOPE_MALFORMED: invalid v3 envelope JSON", e);
        }

        Object preauthObj = env.get("batch_preauthorized");
        Boolean preauth = (preauthObj instanceof Boolean) ? (Boolean) preauthObj : null;
        String rawPhase = env.containsKey("phase") ? strVal(env.get("phase"), "") : null;
        Object leaseObj = env.get("campaign_lease");
        Map<String, Object> campaignLeaseMap = null;
        if (leaseObj != null) {
            if (!(leaseObj instanceof Map)) {
                throw new SecurityException("ENVELOPE_MALFORMED: campaign_lease must be a JSON object");
            }
            campaignLeaseMap = (Map<String, Object>) leaseObj;
        }

        return verifyAndOpenV3Fields(
                env.get("v") instanceof Number ? ((Number) env.get("v")).intValue() : -1,
                strVal(env.get("version"), ""),
                strVal(env.get("alg"), ""),
                strVal(env.get("kid"), ""),
                strVal(env.get("owner_hash"), ""),
                strVal(env.get("target_nickname"), ""),
                strVal(env.get("target_slot"), ""),
                strVal(env.get("target_device_spki_sha256"), ""),
                preauth,
                strVal(env.get("steps_sha256"), ""),
                strVal(env.get("session_id"), "default"),
                strVal(env.get("task_id"), ""),
                env.get("issued_at_ms") instanceof Number ? ((Number) env.get("issued_at_ms")).longValue() : -1L,
                env.get("expires_at_ms") instanceof Number ? ((Number) env.get("expires_at_ms")).longValue() : -1L,
                env.get("seq") instanceof Number ? ((Number) env.get("seq")).longValue() : -1L,
                strVal(env.get("nonce_b64"), ""),
                strVal(env.get("iv_b64"), ""),
                strVal(env.get("aad_b64"), ""),
                strVal(env.get("ciphertext_b64"), ""),
                strVal(env.get("tag_b64"), ""),
                strVal(env.get("sig_b64"), ""),
                rawPhase,
                campaignLeaseMap,
                e2eeMasterKey,
                expectedNickname,
                expectedDeviceSpkiSha256,
                nowMs
        );
    }

    @SuppressWarnings("unchecked")
    private String verifyAndOpenV3Fields(
            int v,
            String ver,
            String alg,
            String rawKid,
            String rawOwnerHash,
            String rawTargetNick,
            String rawTargetSlot,
            String rawTargetSpki,
            Boolean batchPreauthorizedObj,
            String rawStepsSha256,
            String rawSessionId,
            String rawTaskId,
            long issuedAtMs,
            long expiresAtMs,
            long seq,
            String rawNonceB64,
            String rawIvB64,
            String rawAadB64,
            String rawCiphertextB64,
            String rawTagB64,
            String rawSigB64,
            String rawPhase,
            Map<String, Object> campaignLeaseMap,
            byte[] e2eeMasterKey,
            String expectedNickname,
            String expectedDeviceSpkiSha256,
            long nowMs
    ) {
        assertConfiguredOrThrow();
        if (e2eeMasterKey == null || e2eeMasterKey.length != 32) {
            throw new SecurityException("KEY_INVALID: 256-bit E2EE master key required");
        }
        if (v != ENVELOPE_V3 || !"3.0".equals(ver) || !ENVELOPE_ALG.equals(alg)) {
            throw new SecurityException("ALG_UNSUPPORTED: unsupported ChaosEnvelope v3 version or algorithm");
        }
        if (batchPreauthorizedObj == null) {
            throw new SecurityException("ENVELOPE_MALFORMED: missing boolean batch_preauthorized");
        }
        final boolean batchPreauthorized = batchPreauthorizedObj;

        final byte[] ownerSpkiDer = decodePinnedOwnerSpki();
        final String expectedKid = computeSha256Hex(ownerSpkiDer);

        String gotKid = rawKid.trim().toLowerCase(Locale.ROOT);
        if (gotKid.isEmpty() || !constantTimeEqualsAscii(expectedKid, gotKid)) {
            throw new SecurityException("KID_MISMATCH: envelope key ID does not match pinned owner SPKI");
        }

        String gotOwnerHash = rawOwnerHash.trim().toLowerCase(Locale.ROOT);
        if (gotOwnerHash.isEmpty() || !constantTimeEqualsAscii(expectedOwnerHash, gotOwnerHash)) {
            throw new SecurityException("OWNER_HASH_MISMATCH: owner identity digest mismatch");
        }

        String targetNick = rawTargetNick.trim().toLowerCase(Locale.ROOT);
        String targetSlot = rawTargetSlot.trim().toLowerCase(Locale.ROOT);
        String targetSpki = rawTargetSpki.trim().toLowerCase(Locale.ROOT);
        String stepsSha256 = rawStepsSha256.trim().toLowerCase(Locale.ROOT);
        String sessionId = rawSessionId.trim();
        String taskId = rawTaskId.trim();
        String nonceB64 = rawNonceB64.trim();

        final byte[] nonceBytes;
        final byte[] ivBytes;
        final byte[] aadBytes;
        final byte[] ciphertext;
        final byte[] tagBytes;
        final byte[] sigDer;
        try {
            nonceBytes = Base64.getDecoder().decode(nonceB64);
            ivBytes = Base64.getDecoder().decode(rawIvB64.trim());
            aadBytes = Base64.getDecoder().decode(rawAadB64.trim());
            ciphertext = Base64.getDecoder().decode(rawCiphertextB64.trim());
            tagBytes = Base64.getDecoder().decode(rawTagB64.trim());
            sigDer = Base64.getDecoder().decode(rawSigB64.trim());
        } catch (Exception e) {
            throw new SecurityException("ENVELOPE_MALFORMED: failed decoding v3 Base64 fields", e);
        }

        if (taskId.isEmpty() || targetNick.isEmpty() || targetSpki.length() != 64 || stepsSha256.length() != 64
                || nonceBytes.length < 16 || ivBytes.length != GCM_IV_BYTES || tagBytes.length != GCM_TAG_BYTES) {
            throw new SecurityException("ENVELOPE_MALFORMED: invalid v3 field lengths");
        }

        String cleanPhase = rawPhase == null ? null : rawPhase.trim().toUpperCase(Locale.ROOT);
        if (cleanPhase != null && !"INVESTIGATE".equals(cleanPhase)
                && !"APPROVE_ONCE".equals(cleanPhase)
                && !"EXECUTE_SILENTLY".equals(cleanPhase)
                && !"REPORT_ALL".equals(cleanPhase)) {
            throw new SecurityException("ENVELOPE_MALFORMED: unsupported envelope phase '" + rawPhase + "'");
        }

        byte[] expectedAad = (cleanPhase == null && campaignLeaseMap == null)
                ? buildCanonicalAadV3(
                        ENVELOPE_V3, ENVELOPE_ALG, batchPreauthorized, expiresAtMs, issuedAtMs,
                        gotKid, nonceB64, gotOwnerHash, seq, sessionId, stepsSha256,
                        targetSpki, targetNick, targetSlot, taskId)
                : buildCanonicalAadV3Extended(
                        ENVELOPE_V3, ENVELOPE_ALG, batchPreauthorized, expiresAtMs, issuedAtMs,
                        gotKid, nonceB64, gotOwnerHash, seq, sessionId, stepsSha256,
                        targetSpki, targetNick, targetSlot, taskId, cleanPhase, campaignLeaseMap);
        if (!MessageDigest.isEqual(expectedAad, aadBytes)) {
            throw new SecurityException("AAD_TAMPERED: v3 outer fields do not match canonical AAD");
        }

        // Cross-device isolation: Android verifier accepts ONLY "mobile" slot + matching nickname/SPKI
        if (!"mobile".equals(targetSlot)) {
            throw new SecurityException("TARGET_DEVICE_MISMATCH: Android verifier requires target_slot='mobile'");
        }
        String expNick = expectedNickname == null ? "" : expectedNickname.trim().toLowerCase(Locale.ROOT);
        if (expNick.isEmpty() || !constantTimeEqualsAscii(expNick, targetNick)) {
            throw new SecurityException("TARGET_DEVICE_MISMATCH: target_nickname mismatch");
        }
        String expSpki = expectedDeviceSpkiSha256 == null ? "" : expectedDeviceSpkiSha256.trim().toLowerCase(Locale.ROOT);
        if (expSpki.isEmpty() || !constantTimeEqualsAscii(expSpki, targetSpki)) {
            throw new SecurityException("TARGET_DEVICE_MISMATCH: target_device_spki_sha256 mismatch");
        }

        long ttlBound = (campaignLeaseMap != null) ? MAX_CAMPAIGN_TTL_MS : MAX_TTL_MS;
        if (issuedAtMs < 0L || expiresAtMs <= issuedAtMs || (expiresAtMs - issuedAtMs) > ttlBound) {
            throw new SecurityException("TTL_WINDOW_INVALID: envelope TTL out of range");
        }
        if (campaignLeaseMap != null) {
            if (!campaignLeaseMap.containsKey("issued_at_ms") || !campaignLeaseMap.containsKey("expires_at_ms")) {
                throw new SecurityException("CAMPAIGN_LEASE_INVALID: missing issued_at_ms or expires_at_ms");
            }
            long leaseIssuedAtMs = strictLeaseLong(campaignLeaseMap, "issued_at_ms", -1L);
            long leaseExpiresAtMs = strictLeaseLong(campaignLeaseMap, "expires_at_ms", 0L);
            if (leaseIssuedAtMs < 0L || issuedAtMs < leaseIssuedAtMs) {
                throw new SecurityException(
                        "TTL_WINDOW_INVALID: envelope issued_at_ms precedes campaign_lease issued_at_ms");
            }
            if (leaseExpiresAtMs <= 0L || expiresAtMs > leaseExpiresAtMs) {
                throw new SecurityException(
                        "TTL_WINDOW_INVALID: envelope expires_at_ms exceeds campaign_lease expires_at_ms");
            }
        }
        if (nowMs > expiresAtMs) {
            throw new SecurityException("TTL_EXPIRED: envelope expired");
        }
        if (issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS) {
            throw new SecurityException("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms too far in future");
        }

        byte[] transcript = buildSignatureTranscript(SIG_DOMAIN_PREFIX_V3, aadBytes, ivBytes, ciphertext, tagBytes);
        if (!verifyEcdsaSignature(ownerSpkiDer, transcript, sigDer)) {
            throw new SecurityException("SIGNATURE_INVALID: ECDSA P-256 signature rejected before v3 decryption");
        }

        String scopedSession = targetNick + ":" + sessionId;
        synchronized (replayLock) {
            checkReplayLocked(nonceB64, scopedSession, seq);

            final String plainJson;
            final Map<String, Object> taskMap;
            try {
                byte[] infoSuffix = (targetNick + "|" + taskId).getBytes(StandardCharsets.UTF_8);
                byte[] perEnvelopeKey = hkdfSha256(
                        e2eeMasterKey,
                        nonceBytes,
                        concat(HKDF_INFO_PREFIX_V3, infoSuffix),
                        32
                );
                byte[] plainBytes = decryptAes256Gcm(perEnvelopeKey, ivBytes, aadBytes, ciphertext, tagBytes);
                Arrays.fill(perEnvelopeKey, (byte) 0);
                plainJson = new String(plainBytes, StandardCharsets.UTF_8);
                Object parsed = VerifierJson.parse(plainJson);
                if (!(parsed instanceof Map)) {
                    throw new SecurityException("PAYLOAD_INVALID: decrypted v3 payload must be a JSON object");
                }
                taskMap = (Map<String, Object>) parsed;
            } catch (SecurityException se) {
                throw se;
            } catch (Exception e) {
                throw new SecurityException("GCM_AUTH_FAILED: AES-256-GCM decryption failed", e);
            }

            String computedStepsSha = computeCanonicalStepsSha256(taskMap);
            if (!constantTimeEqualsAscii(stepsSha256, computedStepsSha)) {
                throw new SecurityException(
                        "STEPS_DIGEST_MISMATCH: decrypted steps[] digest does not match signed steps_sha256");
            }

            validateAllowlistedV3MobileMap(taskMap);
            if ("INVESTIGATE".equals(cleanPhase)) {
                if (campaignLeaseMap != null) {
                    throw new SecurityException("CAMPAIGN_LEASE_INVALID: Phase 0 INVESTIGATE must not include campaign_lease");
                }
                verifyReadOnlyInvestigationSteps(taskMap);
            }
            if (taskMap.containsKey("waves")) {
                throw new SecurityException(
                        "UNSUPPORTED_CONTAINER: waves[] execution requires per-wave dispatch; send item_groups[] or steps[].");
            }
            if (campaignLeaseMap != null) {
                registerOrVerifyCampaignLeaseLocked(campaignLeaseMap, stepsSha256, nowMs);
            } else {
                if (taskMap.containsKey("item_groups")) {
                    throw new SecurityException("UNLEASED_MUTATION_FORBIDDEN: item_groups requires CampaignApprovalLease");
                }
                if (!"INVESTIGATE".equals(cleanPhase) && !batchPreauthorized && hasAnyMutatingAction(taskMap)) {
                    throw new SecurityException(
                            "UNLEASED_MUTATION_FORBIDDEN: mutating v3 payload requires CampaignApprovalLease or batch_preauthorized=true");
                }
            }
            commitReplayLocked(nonceB64, scopedSession, seq);
            return VerifierJson.canonicalize(taskMap);
        }
    }

    private static boolean hasAutoRelaunchFlag(Map<String, Object> step) {
        if (step == null || !step.containsKey("auto_relaunch")) {
            return false;
        }
        Object raw = step.get("auto_relaunch");
        return raw != null && !Boolean.FALSE.equals(raw);
    }

    @SuppressWarnings("unchecked")
    public static boolean isMutatingStepMap(Map<String, Object> step) {
        if (step == null) return true;
        if (hasAutoRelaunchFlag(step)) {
            return true;
        }
        String cmd = strVal(step.get("cmd"), "").trim().toLowerCase(Locale.ROOT);
        if (cmd.isEmpty() || MUTATING_OPS.contains(cmd) || !PHASE0_READONLY_OPS.contains(cmd)) {
            return true;
        }
        if ("swipe".equals(cmd) || "ui.swipe".equals(cmd)) {
            if (validateReadOnlySwipe(step) != null) {
                return true;
            }
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    public static boolean hasAnyMutatingAction(Map<String, Object> taskMap) {
        if (taskMap == null) return true;
        if (taskMap.containsKey("cmd") && isMutatingStepMap(taskMap)) {
            return true;
        }
        Object rawSteps = taskMap.get("steps");
        if (rawSteps instanceof List) {
            for (Object item : (List<?>) rawSteps) {
                if (!(item instanceof Map) || isMutatingStepMap((Map<String, Object>) item)) {
                    return true;
                }
            }
        }
        Object rawGroups = taskMap.get("item_groups");
        if (rawGroups != null) {
            if (!(rawGroups instanceof List) || itemGroupsHaveMutation((List<?>) rawGroups)) {
                return true;
            }
        }
        Object rawWaves = taskMap.get("waves");
        if (rawWaves != null) {
            if (!(rawWaves instanceof List)) return true;
            for (Object wObj : (List<?>) rawWaves) {
                if (!(wObj instanceof Map)) return true;
                Map<String, Object> wave = (Map<String, Object>) wObj;
                Object scObjList = wave.get("scroll_steps");
                if (scObjList != null) {
                    if (!(scObjList instanceof List)) return true;
                    for (Object scObj : (List<?>) scObjList) {
                        if (!(scObj instanceof Map) || isMutatingStepMap((Map<String, Object>) scObj)) {
                            return true;
                        }
                    }
                }
                Object wgObj = wave.get("item_groups");
                if (wgObj != null) {
                    if (!(wgObj instanceof List) || itemGroupsHaveMutation((List<?>) wgObj)) {
                        return true;
                    }
                }
                Object wsObj = wave.get("steps");
                if (wsObj != null) {
                    if (!(wsObj instanceof List)) return true;
                    for (Object sObj : (List<?>) wsObj) {
                        if (!(sObj instanceof Map) || isMutatingStepMap((Map<String, Object>) sObj)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private static boolean itemGroupsHaveMutation(List<?> groups) {
        for (Object grpObj : groups) {
            if (!(grpObj instanceof Map)) return true;
            Map<String, Object> grp = (Map<String, Object>) grpObj;
            Object gSteps = grp.get("steps");
            if (!(gSteps instanceof List)) return true;
            for (Object sObj : (List<?>) gSteps) {
                if (!(sObj instanceof Map) || isMutatingStepMap((Map<String, Object>) sObj)) {
                    return true;
                }
            }
            Object recNav = grp.get("recovery_nav");
            if (recNav != null) {
                if (!(recNav instanceof List)) return true;
                for (Object rObj : (List<?>) recNav) {
                    if (!(rObj instanceof Map) || isMutatingStepMap((Map<String, Object>) rObj)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    public static boolean hasAnyMutatingJson(JSONObject obj) {
        if (obj == null) return true;
        Object parsed = VerifierJson.parse(obj.toString());
        if (!(parsed instanceof Map)) return true;
        return hasAnyMutatingAction((Map<String, Object>) parsed);
    }

    @SuppressWarnings("unchecked")
    public static void verifyReadOnlyInvestigationSteps(Map<String, Object> taskMap) {
        if (taskMap == null) {
            throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: null investigation payload");
        }
        boolean hasCmd = taskMap.containsKey("cmd");
        boolean hasSteps = taskMap.containsKey("steps");
        boolean hasGroups = taskMap.containsKey("item_groups");
        boolean hasWaves = taskMap.containsKey("waves");
        if (hasCmd && (hasSteps || hasGroups || hasWaves)) {
            throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: cannot mix cmd with steps, item_groups, or waves in INVESTIGATE");
        }
        if (hasGroups) {
            throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: item_groups forbidden in INVESTIGATE");
        }
        if (hasWaves) {
            throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: waves forbidden in INVESTIGATE");
        }
        List<Map<String, Object>> steps = new ArrayList<>();
        if (hasCmd) {
            steps.add(taskMap);
        }
        if (hasSteps) {
            Object rawSteps = taskMap.get("steps");
            if (!(rawSteps instanceof List)) {
                throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: steps must be an array");
            }
            for (Object item : (List<?>) rawSteps) {
                if (!(item instanceof Map)) {
                    throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: step must be an object");
                }
                steps.add((Map<String, Object>) item);
            }
        }
        if (steps.isEmpty()) {
            throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE requires at least one read-only step");
        }
        for (int i = 0; i < steps.size(); i++) {
            Map<String, Object> step = steps.get(i);
            checkNoForbiddenKeysMap(step);
            if (hasAutoRelaunchFlag(step)) {
                throw new SecurityException(
                        "PHASE0_MUTATION_FORBIDDEN: auto_relaunch is forbidden in INVESTIGATE phase at step " + i);
            }
            String cmd = strVal(step.get("cmd"), "").trim().toLowerCase(Locale.ROOT);
            if (cmd.isEmpty() || MUTATING_OPS.contains(cmd) || !PHASE0_READONLY_OPS.contains(cmd)) {
                throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: mutating or non-readonly opcode '" + cmd + "' at step " + i);
            }
            if ("swipe".equals(cmd) || "ui.swipe".equals(cmd)) {
                String swipeErr = validateReadOnlySwipe(step);
                if (swipeErr != null) {
                    throw new SecurityException("PHASE0_MUTATION_FORBIDDEN: " + swipeErr);
                }
            }
        }
    }

    private void registerOrVerifyCampaignLeaseLocked(
            Map<String, Object> leaseMap,
            String envelopeStepsSha256,
            long nowMs
    ) {
        String cid = strVal(leaseMap.get("campaign_id"), "").trim();
        String planDigest = strVal(leaseMap.get("plan_digest_sha256"), "").trim().toLowerCase(Locale.ROOT);
        String leaseStepsSha = strVal(leaseMap.get("steps_sha256"), "").trim().toLowerCase(Locale.ROOT);
        long maxBudget = strictLeaseLong(leaseMap, "max_approval_budget", 1L);
        long consumed = strictLeaseLong(leaseMap, "approvals_consumed", 1L);
        String midPol = strVal(leaseMap.get("mid_run_approval_policy"), "");
        String postPol = strVal(leaseMap.get("post_run_approval_policy"), "");
        String unexpPol = strVal(leaseMap.get("unexpected_policy"), "");
        long waveIndexLong = strictLeaseLong(leaseMap, "wave_index", 0L);
        long maxWavesLong = strictLeaseLong(leaseMap, "max_waves", 16L);
        if (waveIndexLong < Integer.MIN_VALUE || waveIndexLong > Integer.MAX_VALUE
                || maxWavesLong < Integer.MIN_VALUE || maxWavesLong > Integer.MAX_VALUE) {
            throw new SecurityException("CAMPAIGN_LEASE_INVALID: wave_index or max_waves out of int range");
        }
        int waveIndex = (int) waveIndexLong;
        int maxWaves = (int) maxWavesLong;
        long issuedAtMs = strictLeaseLong(leaseMap, "issued_at_ms", 0L);
        long expiresAtMs = strictLeaseLong(leaseMap, "expires_at_ms", 0L);

        if (cid.isEmpty() || planDigest.length() != 64) {
            throw new SecurityException("CAMPAIGN_LEASE_INVALID: missing campaign_id or plan_digest_sha256");
        }
        if (maxBudget != MAX_APPROVALS || consumed != 1L || !"FORBIDDEN".equals(midPol) || !"FORBIDDEN".equals(postPol)) {
            throw new SecurityException("APPROVAL_BUDGET_EXCEEDED: MAX_APPROVALS=1 and mid/post FORBIDDEN required");
        }
        if (!"SKIP_AND_DEFER_TO_END_REPORT".equals(unexpPol)) {
            throw new SecurityException("CAMPAIGN_LEASE_INVALID: unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT");
        }
        if (!leaseStepsSha.isEmpty() && !constantTimeEqualsAscii(envelopeStepsSha256, leaseStepsSha)) {
            throw new SecurityException("STEPS_DIGEST_MISMATCH: campaign_lease steps_sha256 mismatch");
        }
        if (issuedAtMs < 0L || expiresAtMs <= issuedAtMs || (expiresAtMs - issuedAtMs) > MAX_CAMPAIGN_TTL_MS) {
            throw new SecurityException("TTL_WINDOW_INVALID: campaign_lease TTL window out of range");
        }
        if (nowMs > expiresAtMs) {
            throw new SecurityException("TTL_EXPIRED: campaign_lease expired");
        }
        if (waveIndex < 0 || maxWaves < 1 || waveIndex >= maxWaves) {
            throw new SecurityException("CAMPAIGN_LEASE_INVALID: wave_index out of bounds");
        }

        java.util.Iterator<Map.Entry<String, CampaignBudgetRecord>> it = activeCampaignBudgetCache.entrySet().iterator();
        while (it.hasNext()) {
            if (nowMs > it.next().getValue().expiresAtMs) {
                it.remove();
            }
        }
        java.util.Iterator<Map.Entry<String, Long>> compIt = completedCampaignReplayCache.entrySet().iterator();
        while (compIt.hasNext()) {
            if (nowMs > compIt.next().getValue()) {
                compIt.remove();
            }
        }

        if (completedCampaignReplayCache.containsKey(cid)) {
            throw new SecurityException("APPROVAL_BUDGET_EXCEEDED: duplicate or non-monotonic wave/approval registration for " + cid);
        }

        CampaignBudgetRecord existing = activeCampaignBudgetCache.get(cid);
        if (existing == null) {
            if (waveIndex != 0) {
                throw new SecurityException("CAMPAIGN_LEASE_INVALID: first wave must have wave_index == 0, got " + waveIndex);
            }
            // Single-wave (max_waves == 1) leases complete immediately on wave 0: move directly
            // into the bounded completed replay cache instead of pinning a slot in the 128-entry
            // active multi-wave cache (#282).
            if (maxWaves == 1) {
                recordCompletedCampaignLocked(cid, expiresAtMs);
                return;
            }
            if (activeCampaignBudgetCache.size() >= 128) {
                throw new SecurityException("APPROVAL_BUDGET_EXCEEDED: active campaign lease capacity reached");
            }
            CampaignBudgetRecord rec = new CampaignBudgetRecord(planDigest, expiresAtMs, maxWaves);
            rec.seenWaves.add(waveIndex);
            rec.lastWaveIndex = 0;
            activeCampaignBudgetCache.put(cid, rec);
            return;
        }
        if (!constantTimeEqualsAscii(existing.planDigestSha256, planDigest)) {
            throw new SecurityException("APPROVAL_BUDGET_EXCEEDED: plan_digest_sha256 mismatch across waves");
        }
        if (maxWaves != existing.maxWaves) {
            throw new SecurityException("APPROVAL_BUDGET_EXCEEDED: max_waves mismatch across waves");
        }
        if (waveIndex == 0 || waveIndex <= existing.lastWaveIndex || waveIndex >= existing.maxWaves
                || existing.seenWaves.contains(waveIndex)) {
            throw new SecurityException("APPROVAL_BUDGET_EXCEEDED: duplicate or non-monotonic wave/approval registration for " + cid);
        }
        existing.seenWaves.add(waveIndex);
        existing.lastWaveIndex = waveIndex;
        if (waveIndex == existing.maxWaves - 1) {
            activeCampaignBudgetCache.remove(cid);
            recordCompletedCampaignLocked(cid, existing.expiresAtMs);
        }
    }

    private void recordCompletedCampaignLocked(String cid, long expiresAtMs) {
        completedCampaignReplayCache.remove(cid);
        if (completedCampaignReplayCache.size() >= COMPLETED_CAMPAIGN_REPLAY_CAPACITY) {
            // Fail closed: never silently evict unexpired completed leases within their TTL window.
            throw new SecurityException("APPROVAL_BUDGET_EXCEEDED: completed campaign replay capacity reached");
        }
        completedCampaignReplayCache.put(cid, expiresAtMs);
    }

    public int activeCampaignCacheSize() {
        synchronized (replayLock) {
            return activeCampaignBudgetCache.size();
        }
    }

    public int completedCampaignReplaySize() {
        synchronized (replayLock) {
            return completedCampaignReplayCache.size();
        }
    }

    static String validateReadOnlySwipe(Map<String, Object> step) {
        return SwipeValidator.validateReadOnlySwipe(step, "INVESTIGATE");
    }

    private static long strictLeaseLong(Map<String, Object> leaseMap, String field, long defaultValue) {
        if (!leaseMap.containsKey(field)) {
            return defaultValue;
        }
        Object val = leaseMap.get(field);
        if (val instanceof Byte || val instanceof Short || val instanceof Integer || val instanceof Long) {
            return ((Number) val).longValue();
        }
        if (val instanceof BigInteger) {
            try {
                return ((BigInteger) val).longValueExact();
            } catch (ArithmeticException ignored) {
                throw new SecurityException("CAMPAIGN_LEASE_INVALID: " + field + " out of long range");
            }
        }
        throw new SecurityException("CAMPAIGN_LEASE_INVALID: " + field + " must be an integer");
    }

    private static byte[] buildCanonicalAadV3Extended(
            int v,
            String alg,
            boolean batchPreauthorized,
            long expiresAtMs,
            long issuedAtMs,
            String kid,
            String nonceB64,
            String ownerHash,
            long seq,
            String sessionId,
            String stepsSha256,
            String targetDeviceSpkiSha256,
            String targetNickname,
            String targetSlot,
            String taskId,
            String phase,
            Map<String, Object> campaignLeaseMap
    ) {
        Map<String, Object> aadMap = new TreeMap<>();
        aadMap.put("alg", alg);
        aadMap.put("batch_preauthorized", batchPreauthorized);
        if (campaignLeaseMap != null) {
            aadMap.put("campaign_lease", campaignLeaseMap);
        }
        aadMap.put("expires_at_ms", expiresAtMs);
        aadMap.put("issued_at_ms", issuedAtMs);
        aadMap.put("kid", kid);
        aadMap.put("nonce_b64", nonceB64);
        aadMap.put("owner_hash", ownerHash);
        if (phase != null) {
            aadMap.put("phase", phase);
        }
        aadMap.put("seq", seq);
        aadMap.put("session_id", sessionId);
        aadMap.put("steps_sha256", stepsSha256);
        aadMap.put("target_device_spki_sha256", targetDeviceSpkiSha256);
        aadMap.put("target_nickname", targetNickname);
        aadMap.put("target_slot", targetSlot);
        aadMap.put("task_id", taskId);
        aadMap.put("v", v);
        return VerifierJson.canonicalize(aadMap).getBytes(StandardCharsets.UTF_8);
    }

    public void verifyCampaignLeaseOnly(Map<String, Object> leaseMap, String payloadStepsSha256, long nowMs) {
        if (leaseMap == null) {
            throw new SecurityException("CAMPAIGN_LEASE_INVALID: missing campaign_lease");
        }
        String leaseStepsSha = strVal(leaseMap.get("steps_sha256"), "").trim().toLowerCase(Locale.ROOT);
        if (payloadStepsSha256 != null && !payloadStepsSha256.isEmpty() && leaseStepsSha.isEmpty()) {
            throw new SecurityException("STEPS_DIGEST_MISMATCH: campaign_lease missing steps_sha256");
        }
        synchronized (replayLock) {
            registerOrVerifyCampaignLeaseLocked(leaseMap, payloadStepsSha256 == null ? "" : payloadStepsSha256, nowMs);
        }
    }

    @SuppressWarnings("unchecked")
    public static String computeCanonicalStepsSha256(Map<String, Object> taskMap) {
        if (taskMap != null) {
            boolean hasSteps = taskMap.containsKey("steps");
            boolean hasGroups = taskMap.containsKey("item_groups");
            boolean hasWaves = taskMap.containsKey("waves");
            int containerCount = (hasSteps ? 1 : 0) + (hasGroups ? 1 : 0) + (hasWaves ? 1 : 0);
            if (containerCount > 1 || (taskMap.containsKey("cmd") && containerCount > 0)) {
                throw new SecurityException("CWE78_CMD_REJECTED: cannot mix cmd, steps, item_groups, and waves");
            }
        }
        Object stepsObj = taskMap == null ? null : taskMap.get("steps");
        List<?> stepsList;
        if (stepsObj instanceof List) {
            stepsList = (List<?>) stepsObj;
        } else if (taskMap != null && taskMap.get("item_groups") instanceof List) {
            stepsList = (List<?>) taskMap.get("item_groups");
        } else if (taskMap != null && taskMap.get("waves") instanceof List) {
            stepsList = (List<?>) taskMap.get("waves");
        } else {
            stepsList = Collections.emptyList();
        }
        byte[] canonical = VerifierJson.canonicalize(stepsList)
                .getBytes(StandardCharsets.UTF_8);
        return computeSha256Hex(canonical);
    }

    @SuppressWarnings("unchecked")
    public static void validateAllowlistedV3MobileMap(Map<String, Object> taskMap) {
        if (taskMap == null) {
            throw new SecurityException("CWE78_CMD_REJECTED: null decrypted v3 task");
        }
        checkNoForbiddenKeysMap(taskMap);
        int containerCount = (taskMap.containsKey("cmd") ? 1 : 0)
                + (taskMap.containsKey("steps") ? 1 : 0)
                + (taskMap.containsKey("item_groups") ? 1 : 0)
                + (taskMap.containsKey("waves") ? 1 : 0);
        if (containerCount > 1) {
            throw new SecurityException("CWE78_CMD_REJECTED: cannot mix cmd, steps, item_groups, and waves");
        }

        boolean hasAction = false;
        if (taskMap.containsKey("cmd")) {
            String cmd = strVal(taskMap.get("cmd"), "").trim();
            checkMobileV3Command(cmd);
            hasAction = true;
        }
        if (taskMap.containsKey("steps")) {
            Object rawSteps = taskMap.get("steps");
            if (!(rawSteps instanceof List) || ((List<?>) rawSteps).isEmpty()) {
                throw new SecurityException("CWE78_CMD_REJECTED: 'steps' must be a non-empty array");
            }
            List<?> steps = (List<?>) rawSteps;
            for (int i = 0; i < steps.size(); i++) {
                Object item = steps.get(i);
                if (!(item instanceof Map)) {
                    throw new SecurityException("CWE78_CMD_REJECTED: step " + i + " is not an object");
                }
                Map<String, Object> stepMap = (Map<String, Object>) item;
                checkNoForbiddenKeysMap(stepMap);
                String scmd = strVal(stepMap.get("cmd"), "").trim();
                checkMobileV3Command(scmd);
            }
            hasAction = true;
        }
        if (taskMap.containsKey("item_groups")) {
            validateItemGroupsV3(taskMap.get("item_groups"), "item_groups");
            hasAction = true;
        }
        if (taskMap.containsKey("waves")) {
            Object rawWaves = taskMap.get("waves");
            if (!(rawWaves instanceof List) || ((List<?>) rawWaves).isEmpty()) {
                throw new SecurityException("CWE78_CMD_REJECTED: 'waves' must be a non-empty array");
            }
            List<?> waves = (List<?>) rawWaves;
            for (int w = 0; w < waves.size(); w++) {
                Object wObj = waves.get(w);
                if (!(wObj instanceof Map)) {
                    throw new SecurityException("CWE78_CMD_REJECTED: waves[" + w + "] is not an object");
                }
                Map<String, Object> wMap = (Map<String, Object>) wObj;
                checkNoForbiddenKeysMap(wMap);
                if (wMap.containsKey("scroll_steps")) {
                    Object rawScroll = wMap.get("scroll_steps");
                    if (!(rawScroll instanceof List)) {
                        throw new SecurityException("CWE78_CMD_REJECTED: waves[" + w + "].scroll_steps must be an array");
                    }
                    if (!((List<?>) rawScroll).isEmpty()) {
                        Map<String, Object> scWrap = new LinkedHashMap<>();
                        scWrap.put("steps", rawScroll);
                        verifyReadOnlyInvestigationSteps(scWrap);
                    }
                }
                boolean hasWGroups = wMap.containsKey("item_groups");
                boolean hasWSteps = wMap.containsKey("steps");
                if (hasWGroups && hasWSteps) {
                    throw new SecurityException("CWE78_CMD_REJECTED: waves[" + w + "] cannot mix item_groups and steps");
                }
                if (hasWGroups) {
                    validateItemGroupsV3(wMap.get("item_groups"), "waves[" + w + "].item_groups");
                } else if (hasWSteps) {
                    Object wStepsObj = wMap.get("steps");
                    if (!(wStepsObj instanceof List) || ((List<?>) wStepsObj).isEmpty()) {
                        throw new SecurityException("CWE78_CMD_REJECTED: waves[" + w + "].steps must be non-empty");
                    }
                    for (Object sItem : (List<?>) wStepsObj) {
                        if (!(sItem instanceof Map)) {
                            throw new SecurityException("CWE78_CMD_REJECTED: waves[" + w + "] step is not an object");
                        }
                        Map<String, Object> sMap = (Map<String, Object>) sItem;
                        checkNoForbiddenKeysMap(sMap);
                        checkMobileV3Command(strVal(sMap.get("cmd"), "").trim());
                    }
                } else {
                    throw new SecurityException("CWE78_CMD_REJECTED: waves[" + w + "] must contain item_groups or steps");
                }
            }
            hasAction = true;
        }
        if (!strVal(taskMap.get("goal"), "").trim().isEmpty()) {
            hasAction = true;
        }
        if (!hasAction) {
            throw new SecurityException("CWE78_CMD_REJECTED: task contains no allowlisted v3 action");
        }
    }

    @SuppressWarnings("unchecked")
    private static void validateItemGroupsV3(Object rawGroups, String label) {
        if (!(rawGroups instanceof List) || ((List<?>) rawGroups).isEmpty()) {
            throw new SecurityException("CWE78_CMD_REJECTED: '" + label + "' must be a non-empty array");
        }
        List<?> groups = (List<?>) rawGroups;
        for (int g = 0; g < groups.size(); g++) {
            Object gObj = groups.get(g);
            if (!(gObj instanceof Map)) {
                throw new SecurityException("CWE78_CMD_REJECTED: " + label + "[" + g + "] is not an object");
            }
            Map<String, Object> gMap = (Map<String, Object>) gObj;
            checkNoForbiddenKeysMap(gMap);
            Object gStepsObj = gMap.get("steps");
            if (!(gStepsObj instanceof List) || ((List<?>) gStepsObj).isEmpty()) {
                throw new SecurityException("CWE78_CMD_REJECTED: " + label + "[" + g + "].steps must be non-empty");
            }
            for (Object sItem : (List<?>) gStepsObj) {
                if (!(sItem instanceof Map)) {
                    throw new SecurityException("CWE78_CMD_REJECTED: " + label + "[" + g + "] step is not an object");
                }
                Map<String, Object> sMap = (Map<String, Object>) sItem;
                checkNoForbiddenKeysMap(sMap);
                checkMobileV3Command(strVal(sMap.get("cmd"), "").trim());
            }
            if (gMap.containsKey("recovery_nav")) {
                Object recNavObj = gMap.get("recovery_nav");
                if (!(recNavObj instanceof List)) {
                    throw new SecurityException("CWE78_CMD_REJECTED: " + label + "[" + g + "].recovery_nav must be an array");
                }
                if (!((List<?>) recNavObj).isEmpty()) {
                    Map<String, Object> recWrap = new LinkedHashMap<>();
                    recWrap.put("steps", recNavObj);
                    verifyReadOnlyInvestigationSteps(recWrap);
                }
            }
        }
    }

    public static String mobileCommandHint(String cmd) {
        return MobileCommandHints.mobileCommandHint(cmd);
    }

    private static void checkMobileV3Command(String cmd) {
        if (DESKTOP_ONLY_V3_COMMANDS.contains(cmd)
                || cmd.startsWith("browser.")
                || cmd.startsWith("desktop.")
                || cmd.startsWith("cli.")
                || cmd.startsWith("shaft.")) {
            throw new SecurityException(
                    "SLOT_CMD_FORBIDDEN: desktop-only command '" + cmd + "' rejected on mobile slot");
        }
        if (!ALLOWED_V3_MOBILE_COMMANDS.contains(cmd)) {
            String hint = mobileCommandHint(cmd);
            String suffix = hint.isEmpty() ? "" : ". Hint: " + hint;
            throw new SecurityException("CWE78_CMD_REJECTED: disallowed mobile v3 command '" + cmd + "'" + suffix);
        }
    }

    private static void checkNoForbiddenKeysMap(Map<String, Object> map) {
        for (String k : map.keySet()) {
            if (k != null && FORBIDDEN_KEYS.contains(k.trim().toLowerCase(Locale.ROOT))) {
                throw new SecurityException("CWE78_CMD_REJECTED: forbidden field '" + k + "'");
            }
        }
    }

    private void assertConfiguredOrThrow() {
        if (enforceGlobalSealedConfig) {
            SealedConfig.assertSealedOrThrow();
        } else if (expectedOwnerHash.isEmpty()
                || ownerEcdsaSpkiB64.isEmpty()
                || expectedOwnerHash.contains("REPLACE_WITH_")
                || ownerEcdsaSpkiB64.contains("REPLACE_WITH_")) {
            throw new SecurityException("EX_CONFIG(78): Unsealed verifier configuration refuses execution");
        }
    }

    private byte[] decodePinnedOwnerSpki() {
        try {
            return Base64.getDecoder().decode(ownerEcdsaSpkiB64);
        } catch (Exception e) {
            throw new SecurityException("SPKI_INVALID: invalid pinned owner SPKI", e);
        }
    }

    private static String computeSha256Hex(byte[] data) {
        try {
            return SealedConfig.toLowerHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            throw new SecurityException("HASH_ERROR: SHA-256 unavailable", e);
        }
    }

    private static void validateTtlAndSkew(long issuedAtMs, long expiresAtMs, long nowMs) {
        if (issuedAtMs < 0L || expiresAtMs <= issuedAtMs || (expiresAtMs - issuedAtMs) > MAX_TTL_MS) {
            throw new SecurityException("TTL_WINDOW_INVALID: envelope TTL out of range");
        }
        if (nowMs > expiresAtMs) {
            throw new SecurityException("TTL_EXPIRED: envelope expired");
        }
        if (issuedAtMs > nowMs + MAX_FUTURE_SKEW_MS) {
            throw new SecurityException("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms too far in future");
        }
    }

    private static byte[] decryptAes256Gcm(
            byte[] perEnvelopeKey,
            byte[] ivBytes,
            byte[] aadBytes,
            byte[] ciphertext,
            byte[] tagBytes
    ) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.DECRYPT_MODE,
                new SecretKeySpec(perEnvelopeKey, "AES"),
                new GCMParameterSpec(GCM_TAG_BITS, ivBytes)
        );
        cipher.updateAAD(aadBytes);
        return cipher.doFinal(concat(ciphertext, tagBytes));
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
                String hint = mobileCommandHint(cmd);
                String suffix = hint.isEmpty() ? "" : ". Hint: " + hint;
                throw new SecurityException("CWE78_CMD_REJECTED: disallowed command '" + cmd + "'" + suffix);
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
                    String hint = mobileCommandHint(scmd);
                    String suffix = hint.isEmpty() ? "" : ". Hint: " + hint;
                    throw new SecurityException(
                            "CWE78_CMD_REJECTED: disallowed step command '" + scmd + "'" + suffix);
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

    public static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(data == null ? new byte[0] : data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static String sha256SpkiB64(String spkiB64) {
        if (spkiB64 == null || spkiB64.trim().isEmpty()) {
            throw new IllegalArgumentException("Empty SPKI base64");
        }
        byte[] der = Base64.getDecoder().decode(spkiB64.trim());
        if (der.length == 0) {
            throw new IllegalArgumentException("Empty SPKI DER");
        }
        return sha256Hex(der);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseJsonObjectMap(JSONObject obj) {
        if (obj == null) {
            return Collections.emptyMap();
        }
        try {
            Object parsed = VerifierJson.parse(obj.toString());
            if (parsed instanceof Map) {
                return (Map<String, Object>) parsed;
            }
        } catch (Exception ignored) {
        }
        return Collections.emptyMap();
    }

    private static Object safeOpt(JSONObject obj, String key) {
        if (obj == null || key == null) {
            return null;
        }
        return parseJsonObjectMap(obj).get(key);
    }

    private static long mapLongOrDefault(Map<String, Object> map, String key, long fallback) {
        if (map == null || key == null) {
            return fallback;
        }
        Long parsed = SwipeValidator.parseStrictIntegralLongOrNull(map.get(key), false);
        return parsed == null ? fallback : parsed.longValue();
    }

    private static List<String> safeStringList(Map<String, Object> map, String key) {
        Object raw = (map == null || key == null) ? null : map.get(key);
        if (!(raw instanceof List)) {
            return null;
        }
        List<?> src = (List<?>) raw;
        List<String> out = new ArrayList<>(src.size());
        for (Object item : src) {
            out.add(item == null ? "" : String.valueOf(item));
        }
        return out;
    }

    private static List<String> safeStringList(JSONObject obj, String key) {
        return safeStringList(parseJsonObjectMap(obj), key);
    }

    public static String canonicalPeerStreamCertJson(JSONObject cert) {
        if (cert == null) {
            throw new IllegalArgumentException("cert must not be null");
        }
        Map<String, Object> parsed = parseJsonObjectMap(cert);
        Map<String, Object> m = new TreeMap<>();
        List<String> opsRaw = safeStringList(parsed, "allowed_ops");
        List<String> opsList = opsRaw == null ? new ArrayList<>() : new ArrayList<>(opsRaw);
        Collections.sort(opsList);
        Object hostScopeRaw = parsed.get("host_scope");
        if (!(hostScopeRaw instanceof String)) {
            throw new SecurityException("STREAM_CERT_INVALID: host_scope must be a string");
        }
        String hostScopeVal = ((String) hostScopeRaw).trim();
        m.put("allowed_ops", opsList);
        m.put("cert_epoch", mapLongOrDefault(parsed, "cert_epoch", 0L));
        if (parsed.containsKey("enrolled_device_spki_sha256")) {
            Object enrolledRaw = parsed.get("enrolled_device_spki_sha256");
            if (!(enrolledRaw instanceof String) || !isLowerHex64((String) enrolledRaw)) {
                throw new SecurityException(
                        "STREAM_CERT_INVALID: enrolled_device_spki_sha256 must be 64-char lowercase hex");
            }
            m.put("enrolled_device_spki_sha256", (String) enrolledRaw);
        }
        m.put("expires_at_ms", mapLongOrDefault(parsed, "expires_at_ms", 0L));
        m.put("host_scope", hostScopeVal);
        m.put("issued_at_ms", mapLongOrDefault(parsed, "issued_at_ms", 0L));
        m.put("owner_spki_sha256", strVal(parsed.get("owner_spki_sha256"), ""));
        m.put("schema", strVal(parsed.get("schema"), ""));
        m.put("viewer_device_spki_sha256", strVal(parsed.get("viewer_device_spki_sha256"), ""));
        return VerifierJson.canonicalize(m);
    }

    public static String canonicalStreamPopJson(JSONObject pop) {
        if (pop == null) {
            throw new IllegalArgumentException("pop must not be null");
        }
        Map<String, Object> parsed = parseJsonObjectMap(pop);
        Map<String, Object> m = new TreeMap<>();
        m.put("challenge_nonce", strVal(parsed.get("challenge_nonce"), ""));
        m.put("cmd", strVal(parsed.get("cmd"), ""));
        m.put("generation_epoch", mapLongOrDefault(parsed, "generation_epoch", 0L));
        m.put("target_host", strVal(parsed.get("target_host"), ""));
        m.put("ts_ms", mapLongOrDefault(parsed, "ts_ms", 0L));
        m.put("viewer_device_spki_b64", strVal(parsed.get("viewer_device_spki_b64"), ""));
        return VerifierJson.canonicalize(m);
    }

    public static boolean isValidStreamTargetHost(String host) {
        if (host == null || host.isEmpty() || host.length() > 128) {
            return false;
        }
        for (int i = 0; i < host.length(); i++) {
            char ch = host.charAt(i);
            if (ch < 0x21 || ch > 0x7E) {
                return false;
            }
        }
        return true;
    }

    private static boolean isRelaySafeStreamTargetHost(String host) {
        if (!isValidStreamTargetHost(host) || host.length() < 2) {
            return false;
        }
        char first = host.charAt(0);
        boolean alphaNumFirst = (first >= 'A' && first <= 'Z')
                || (first >= 'a' && first <= 'z')
                || (first >= '0' && first <= '9');
        if (!alphaNumFirst) {
            return false;
        }
        for (int i = 1; i < host.length(); i++) {
            char ch = host.charAt(i);
            boolean ok = (ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '.' || ch == '_' || ch == ':' || ch == '-';
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static String sanitizeStreamTargetHostCandidate(String source) {
        if (source == null || source.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(Math.min(128, source.length()));
        boolean lastDash = false;
        for (int i = 0; i < source.length() && sb.length() < 128; i++) {
            char ch = source.charAt(i);
            if (Character.isWhitespace(ch)) {
                if (sb.length() > 0 && !lastDash) {
                    sb.append('-');
                    lastDash = true;
                }
            } else if ((ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '.' || ch == '_' || ch == ':' || ch == '-') {
                if (ch == '-') {
                    if (sb.length() > 0 && !lastDash) {
                        sb.append('-');
                        lastDash = true;
                    }
                } else {
                    sb.append(ch);
                    lastDash = false;
                }
            }
        }
        int end = sb.length();
        while (end > 0 && sb.charAt(end - 1) == '-') {
            end--;
        }
        String sanitized = sb.substring(0, end);
        if (sanitized.isEmpty()) {
            return "";
        }
        char first = sanitized.charAt(0);
        boolean alphaNumFirst = (first >= 'A' && first <= 'Z')
                || (first >= 'a' && first <= 'z')
                || (first >= '0' && first <= '9');
        if (!alphaNumFirst) {
            sanitized = "h-" + sanitized;
        }
        if (sanitized.length() > 128) {
            sanitized = sanitized.substring(0, 128);
        }
        return (sanitized.length() >= 2 && isValidStreamTargetHost(sanitized)) ? sanitized : "";
    }

    /**
     * Resolves a canonical whitespace-free printable ASCII stream target host for PeerStreamCapabilityCert
     * PoP signing and relay routing (#396).
     * Prefers valid {@code deviceId}, else valid {@code nickname}, else a sanitized non-whitespace ASCII
     * fallback from {@code deviceId} then {@code nickname} (never returning an empty or whitespace-containing string).
     */
    public static String resolveCanonicalStreamTargetHost(String deviceId, String nickname) {
        String cleanDeviceId = deviceId == null ? "" : deviceId.trim();
        if (isRelaySafeStreamTargetHost(cleanDeviceId)) {
            return cleanDeviceId;
        }
        String cleanNick = nickname == null ? "" : nickname.trim();
        if (isRelaySafeStreamTargetHost(cleanNick)) {
            return cleanNick;
        }
        String sanitizedDev = sanitizeStreamTargetHostCandidate(cleanDeviceId);
        if (!sanitizedDev.isEmpty()) {
            return sanitizedDev;
        }
        String sanitizedNick = sanitizeStreamTargetHostCandidate(cleanNick);
        if (!sanitizedNick.isEmpty()) {
            return sanitizedNick;
        }
        return "remote-host";
    }

    public static final class VerifiedPeerStreamCert {
        public final String viewerDeviceSpkiSha256;
        public final String enrolledDeviceSpkiSha256;

        public VerifiedPeerStreamCert(String viewerDeviceSpkiSha256, String enrolledDeviceSpkiSha256) {
            this.viewerDeviceSpkiSha256 = viewerDeviceSpkiSha256;
            this.enrolledDeviceSpkiSha256 = enrolledDeviceSpkiSha256 == null ? "" : enrolledDeviceSpkiSha256;
        }
    }

    /**
     * Fail-closed verification of an owner-signed PeerStreamCapabilityCert (schema, owner CA
     * ECDSA P-256 signature, revocation list, min cert epoch, TTL/skew, and allowed_ops).
     * Returns the certified 64-char lowercase hex device SPKI SHA-256 digest.
     */
    public static String verifyPeerStreamCertOnly(
            JSONObject cert,
            String ownerSpkiB64,
            Set<String> revokedSpkis,
            int minCertEpoch,
            long nowMs
    ) {
        return verifyPeerStreamCertDetails(cert, ownerSpkiB64, revokedSpkis, minCertEpoch, nowMs)
                .viewerDeviceSpkiSha256;
    }

    /**
     * Fail-closed verification returning both the certified TEE stream key SPKI SHA-256 and
     * the optional owner-signed enrolled pairing SPKI SHA-256 (empty string if omitted).
     */
    public static VerifiedPeerStreamCert verifyPeerStreamCertDetails(
            JSONObject cert,
            String ownerSpkiB64,
            Set<String> revokedSpkis,
            int minCertEpoch,
            long nowMs
    ) {
        if (cert == null) {
            throw new SecurityException("STREAM_CERT_MISSING: peer_stream_cert is required");
        }
        if (ownerSpkiB64 == null || ownerSpkiB64.trim().isEmpty()) {
            throw new SecurityException("STREAM_CERT_OWNER_UNCONFIGURED: owner SPKI missing");
        }
        byte[] ownerSpkiDer;
        try {
            ownerSpkiDer = Base64.getDecoder().decode(ownerSpkiB64.trim());
        } catch (IllegalArgumentException e) {
            throw new SecurityException("STREAM_CERT_OWNER_INVALID: malformed owner SPKI base64", e);
        }
        if (ownerSpkiDer.length == 0) {
            throw new SecurityException("STREAM_CERT_OWNER_INVALID: empty owner SPKI DER");
        }
        String expectedOwnerSha = sha256Hex(ownerSpkiDer);

        Map<String, Object> certMap = parseJsonObjectMap(cert);

        String schema = strVal(certMap.get("schema"), "");
        Set<String> schemaPermittedOps = allowedOpsForPeerCertSchema(schema);
        if (schemaPermittedOps == null) {
            throw new SecurityException("STREAM_CERT_SCHEMA_INVALID: unexpected schema '" + schema + "'");
        }
        String certOwnerSha = strVal(certMap.get("owner_spki_sha256"), "");
        if (!isLowerHex64(certOwnerSha) || !constantTimeEqualsAscii(expectedOwnerSha, certOwnerSha)) {
            throw new SecurityException("STREAM_CERT_OWNER_MISMATCH: owner_spki_sha256 mismatch");
        }

        String certSigB64 = strVal(certMap.get("signature_b64"), "").trim();
        if (certSigB64.isEmpty()) {
            throw new SecurityException("STREAM_CERT_SIG_MISSING: signature_b64 required");
        }
        byte[] certSigDer;
        try {
            certSigDer = Base64.getDecoder().decode(certSigB64);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("STREAM_CERT_SIG_INVALID: malformed signature_b64", e);
        }
        byte[] certTranscript = canonicalPeerStreamCertJson(cert).getBytes(StandardCharsets.UTF_8);
        if (!verifyEcdsaSignature(ownerSpkiDer, certTranscript, certSigDer)) {
            throw new SecurityException("STREAM_CERT_SIG_INVALID: ECDSA P-256 signature verification failed");
        }

        String viewerSha = strVal(certMap.get("viewer_device_spki_sha256"), "");
        if (!isLowerHex64(viewerSha)) {
            throw new SecurityException("STREAM_CERT_VIEWER_INVALID: viewer_device_spki_sha256 must be 64-char lowercase hex");
        }
        String enrolledSha = "";
        if (certMap.containsKey("enrolled_device_spki_sha256")) {
            Object enrolledRaw = certMap.get("enrolled_device_spki_sha256");
            if (!(enrolledRaw instanceof String) || !isLowerHex64((String) enrolledRaw)) {
                throw new SecurityException(
                        "STREAM_CERT_INVALID: enrolled_device_spki_sha256 must be 64-char lowercase hex");
            }
            enrolledSha = (String) enrolledRaw;
        }
        if (revokedSpkis != null) {
            for (String rev : revokedSpkis) {
                if (rev == null) {
                    continue;
                }
                String cleanRev = rev.trim().toLowerCase(Locale.ROOT);
                if (constantTimeEqualsAscii(viewerSha, cleanRev)) {
                    throw new SecurityException("STREAM_CERT_REVOKED: viewer SPKI is revoked");
                }
                if (!enrolledSha.isEmpty() && constantTimeEqualsAscii(enrolledSha, cleanRev)) {
                    throw new SecurityException("STREAM_CERT_REVOKED: enrolled SPKI is revoked");
                }
            }
        }

        Long certEpochObj = SwipeValidator.parseStrictIntegralLongOrNull(certMap.get("cert_epoch"), false);
        if (certEpochObj == null || certEpochObj.longValue() < Math.max(1, minCertEpoch)) {
            throw new SecurityException("STREAM_CERT_EPOCH_REVOKED: cert_epoch below minimum " + Math.max(1, minCertEpoch));
        }

        Long issuedAtObj = SwipeValidator.parseStrictIntegralLongOrNull(certMap.get("issued_at_ms"), false);
        Long expiresAtObj = SwipeValidator.parseStrictIntegralLongOrNull(certMap.get("expires_at_ms"), false);
        if (issuedAtObj == null || expiresAtObj == null) {
            throw new SecurityException("STREAM_CERT_TTL_INVALID: issued_at_ms and expires_at_ms must be integers");
        }
        long issuedAtMs = issuedAtObj.longValue();
        long expiresAtMs = expiresAtObj.longValue();
        if (issuedAtMs <= 0L || expiresAtMs <= issuedAtMs || (expiresAtMs - issuedAtMs) > MAX_PEER_STREAM_CERT_TTL_MS) {
            throw new SecurityException("STREAM_CERT_TTL_INVALID: cert TTL out of bounds");
        }
        if (issuedAtMs > nowMs + MAX_STREAM_CERT_FUTURE_SKEW_MS || nowMs > expiresAtMs) {
            throw new SecurityException("STREAM_CERT_EXPIRED: cert not valid at current timestamp");
        }

        List<String> allowedOps = safeStringList(certMap, "allowed_ops");
        if (allowedOps == null || allowedOps.isEmpty()) {
            throw new SecurityException("STREAM_CERT_SCOPE_FORBIDDEN: allowed_ops must be non-empty");
        }
        for (int i = 0; i < allowedOps.size(); i++) {
            String op = allowedOps.get(i);
            if (!schemaPermittedOps.contains(op)) {
                throw new SecurityException(
                        "STREAM_CERT_SCOPE_FORBIDDEN: cert allowed_ops contains disallowed op '" + op + "' for " + schema);
            }
        }
        Object hostScopeRaw = certMap.get("host_scope");
        if (!(hostScopeRaw instanceof String)) {
            throw new SecurityException("STREAM_CERT_INVALID: host_scope must be a string");
        }
        return new VerifiedPeerStreamCert(viewerSha, enrolledSha);
    }

    public static String verifyPeerStreamAuth(
            JSONObject cert,
            JSONObject pop,
            String ownerSpkiB64,
            String expectedCmd,
            String expectedHost,
            Set<String> revokedSpkis,
            int minCertEpoch,
            long nowMs
    ) {
        String normCmd = expectedCmd == null ? "" : expectedCmd.trim();
        if (!PEER_CAPABILITY_ALLOWED_OPS_V2.contains(normCmd)) {
            throw new SecurityException(
                    "STREAM_CERT_SCOPE_FORBIDDEN: PeerStreamCapabilityCert is invalid for cmd '" + normCmd + "'");
        }
        if (cert == null || pop == null) {
            throw new SecurityException("STREAM_CERT_MISSING: peer_stream_cert and stream_pop are required");
        }
        String viewerSha = verifyPeerStreamCertOnly(cert, ownerSpkiB64, revokedSpkis, minCertEpoch, nowMs);
        Map<String, Object> certMap = parseJsonObjectMap(cert);
        Map<String, Object> popMap = parseJsonObjectMap(pop);

        List<String> allowedOps = safeStringList(certMap, "allowed_ops");
        boolean grantsCmd = false;
        if (allowedOps != null) {
            for (int i = 0; i < allowedOps.size(); i++) {
                if (normCmd.equals(allowedOps.get(i))) {
                    grantsCmd = true;
                    break;
                }
            }
        }
        if (!grantsCmd) {
            throw new SecurityException("STREAM_CERT_SCOPE_FORBIDDEN: cert does not authorize '" + normCmd + "'");
        }

        String rawExpectedHost = expectedHost == null ? "" : expectedHost;
        if (!rawExpectedHost.isEmpty() && !isValidStreamTargetHost(rawExpectedHost)) {
            throw new SecurityException("STREAM_CERT_HOST_MISMATCH: expected host must be 1..128 printable non-whitespace ASCII");
        }
        String hs = (String) certMap.get("host_scope");
        boolean hostAllowed = "*".equals(hs) || (!rawExpectedHost.isEmpty() && rawExpectedHost.equals(hs));
        if (!hostAllowed) {
            throw new SecurityException("STREAM_CERT_HOST_MISMATCH: host '" + rawExpectedHost + "' outside host_scope");
        }

        String popCmd = strVal(popMap.get("cmd"), "").trim();
        if (!normCmd.equals(popCmd)) {
            throw new SecurityException("STREAM_POP_CMD_MISMATCH: pop.cmd does not match '" + normCmd + "'");
        }
        Object popHostRaw = popMap.get("target_host");
        if (!(popHostRaw instanceof String)) {
            throw new SecurityException("STREAM_POP_HOST_INVALID: pop.target_host must be a string");
        }
        String popHost = (String) popHostRaw;
        if (!isValidStreamTargetHost(popHost)) {
            throw new SecurityException(
                    "STREAM_POP_HOST_INVALID: pop.target_host must be 1..128 printable non-whitespace ASCII");
        }
        if (!rawExpectedHost.isEmpty() && !rawExpectedHost.equals(popHost)) {
            throw new SecurityException("STREAM_POP_HOST_MISMATCH: pop.target_host does not match '" + rawExpectedHost + "'");
        }
        if (!"*".equals(hs) && !hs.equals(popHost)) {
            throw new SecurityException("STREAM_POP_HOST_MISMATCH: pop.target_host outside cert host_scope");
        }
        String popViewerB64 = strVal(popMap.get("viewer_device_spki_b64"), "").trim();
        if (popViewerB64.isEmpty()) {
            throw new SecurityException("STREAM_POP_SPKI_MISSING: viewer_device_spki_b64 required");
        }
        byte[] popViewerDer;
        try {
            popViewerDer = Base64.getDecoder().decode(popViewerB64);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("STREAM_POP_SPKI_INVALID: malformed viewer_device_spki_b64", e);
        }
        if (popViewerDer.length == 0 || !constantTimeEqualsAscii(viewerSha, sha256Hex(popViewerDer))) {
            throw new SecurityException("STREAM_POP_SPKI_MISMATCH: pop SPKI SHA-256 does not match cert");
        }

        Long popEpochObj = SwipeValidator.parseStrictIntegralLongOrNull(popMap.get("generation_epoch"), false);
        if (popEpochObj == null || popEpochObj.longValue() < 1L) {
            throw new SecurityException("STREAM_POP_EPOCH_INVALID: generation_epoch must be positive integer >= 1");
        }
        Long popTsObj = SwipeValidator.parseStrictIntegralLongOrNull(popMap.get("ts_ms"), false);
        if (popTsObj == null) {
            throw new SecurityException("STREAM_POP_TS_INVALID: ts_ms must be integer");
        }
        long skew = Math.abs(nowMs - popTsObj.longValue());
        if (skew > MAX_STREAM_POP_SKEW_MS) {
            throw new SecurityException("STREAM_POP_TS_SKEW: ts_ms outside +/-" + MAX_STREAM_POP_SKEW_MS + "ms window");
        }

        String challengeNonce = strVal(popMap.get("challenge_nonce"), "").trim();
        if (challengeNonce.length() < 16 || challengeNonce.length() > 128) {
            throw new SecurityException("STREAM_POP_NONCE_INVALID: challenge_nonce length must be in [16, 128]");
        }
        for (int i = 0; i < challengeNonce.length(); i++) {
            char ch = challengeNonce.charAt(i);
            if (ch < 0x21 || ch > 0x7E) {
                throw new SecurityException("STREAM_POP_NONCE_INVALID: challenge_nonce must be printable ASCII");
            }
        }

        String popSigB64 = strVal(popMap.get("pop_sig_b64"), "").trim();
        if (popSigB64.isEmpty()) {
            throw new SecurityException("STREAM_POP_SIG_MISSING: pop_sig_b64 required");
        }
        byte[] popSigDer;
        try {
            popSigDer = Base64.getDecoder().decode(popSigB64);
        } catch (IllegalArgumentException e) {
            throw new SecurityException("STREAM_POP_SIG_INVALID: malformed pop_sig_b64", e);
        }
        byte[] popTranscript = canonicalStreamPopJson(pop).getBytes(StandardCharsets.UTF_8);
        if (!verifyEcdsaSignature(popViewerDer, popTranscript, popSigDer)) {
            throw new SecurityException("STREAM_POP_SIG_INVALID: ECDSA P-256 PoP signature verification failed");
        }

        String replayKey = viewerSha + ":" + challengeNonce;
        synchronized (STREAM_POP_REPLAY_LOCK) {
            Iterator<Map.Entry<String, Long>> it = STREAM_POP_NONCE_CACHE.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, Long> entry = it.next();
                Long ts = entry.getValue();
                if (ts == null || Math.abs(nowMs - ts.longValue()) > MAX_STREAM_POP_SKEW_MS * 2L) {
                    it.remove();
                }
            }
            if (STREAM_POP_NONCE_CACHE.containsKey(replayKey)) {
                throw new SecurityException("STREAM_POP_REPLAYED: duplicate challenge_nonce");
            }
            if (STREAM_POP_NONCE_CACHE.size() >= STREAM_POP_NONCE_CAPACITY) {
                throw new SecurityException("STREAM_POP_REPLAY_CACHE_FULL: stream PoP replay cache full");
            }
            STREAM_POP_NONCE_CACHE.put(replayKey, Long.valueOf(nowMs));
        }
        return viewerSha;
    }

    public static JSONObject signStreamPop(
            PrivateKey devicePrivKey,
            byte[] deviceSpkiDer,
            String cmd,
            String targetHost,
            long generationEpoch,
            String challengeNonce,
            long tsMs
    ) throws Exception {
        String normCmd = cmd == null ? "" : cmd.trim();
        if (!PEER_CAPABILITY_ALLOWED_OPS_V2.contains(normCmd)) {
            throw new SecurityException(
                    "STREAM_CERT_SCOPE_FORBIDDEN: cannot sign stream_pop for disallowed cmd '" + normCmd + "'");
        }
        if (devicePrivKey == null || deviceSpkiDer == null || deviceSpkiDer.length == 0) {
            throw new IllegalArgumentException("devicePrivKey and deviceSpkiDer required");
        }
        String normNonce = challengeNonce == null ? "" : challengeNonce.trim();
        if (normNonce.length() < 16 || normNonce.length() > 128) {
            throw new IllegalArgumentException("challengeNonce length must be in [16, 128]");
        }
        if (!isValidStreamTargetHost(targetHost)) {
            throw new IllegalArgumentException(
                    "targetHost must be 1..128 printable non-whitespace ASCII");
        }
        String spkiB64 = Base64.getEncoder().encodeToString(deviceSpkiDer);
        Map<String, Object> popMap = new TreeMap<>();
        popMap.put("challenge_nonce", normNonce);
        popMap.put("cmd", normCmd);
        popMap.put("generation_epoch", generationEpoch);
        popMap.put("target_host", targetHost);
        popMap.put("ts_ms", tsMs);
        popMap.put("viewer_device_spki_b64", spkiB64);
        byte[] transcript = VerifierJson.canonicalize(popMap).getBytes(StandardCharsets.UTF_8);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(devicePrivKey);
        sig.update(transcript);
        popMap.put("pop_sig_b64", Base64.getEncoder().encodeToString(sig.sign()));
        return new JSONObject(VerifierJson.canonicalize(popMap));
    }

    public static JSONObject buildAuthenticatedStreamMessage(
            JSONObject cert,
            PrivateKey devicePrivKey,
            byte[] deviceSpkiDer,
            String cmd,
            String targetHost,
            long generationEpoch,
            String challengeNonce,
            long tsMs,
            JSONObject body
    ) throws Exception {
        Map<String, Object> outMap = new TreeMap<>();
        if (body != null) {
            outMap.putAll(parseJsonObjectMap(body));
        }
        String normCmd = cmd == null ? "" : cmd.trim();
        String normHost = targetHost == null ? "" : targetHost.trim();
        outMap.put("type", normCmd);
        outMap.put("cmd", normCmd);
        if (!normHost.isEmpty()) {
            outMap.put("dst_device_id", normHost);
            outMap.put("host_device_id", normHost);
        }
        outMap.put("generation_epoch", generationEpoch);
        if (cert != null) {
            outMap.put("peer_stream_cert", parseJsonObjectMap(cert));
        }
        if (devicePrivKey != null && deviceSpkiDer != null && deviceSpkiDer.length > 0) {
            JSONObject pop = signStreamPop(
                    devicePrivKey, deviceSpkiDer, normCmd, normHost, generationEpoch, challengeNonce, tsMs);
            outMap.put("stream_pop", parseJsonObjectMap(pop));
        }
        return new JSONObject(VerifierJson.canonicalize(outMap));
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

    static boolean verifyEcdsaSignature(byte[] spkiDer, byte[] transcript, byte[] sigDer) {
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

    private static byte[] buildCanonicalAadV3(
            int v,
            String alg,
            boolean batchPreauthorized,
            long expiresAtMs,
            long issuedAtMs,
            String kid,
            String nonceB64,
            String ownerHash,
            long seq,
            String sessionId,
            String stepsSha256,
            String targetDeviceSpkiSha256,
            String targetNickname,
            String targetSlot,
            String taskId
    ) {
        String json = "{"
                + "\"alg\":" + jsonQuote(alg) + ","
                + "\"batch_preauthorized\":" + (batchPreauthorized ? "true" : "false") + ","
                + "\"expires_at_ms\":" + expiresAtMs + ","
                + "\"issued_at_ms\":" + issuedAtMs + ","
                + "\"kid\":" + jsonQuote(kid) + ","
                + "\"nonce_b64\":" + jsonQuote(nonceB64) + ","
                + "\"owner_hash\":" + jsonQuote(ownerHash) + ","
                + "\"seq\":" + seq + ","
                + "\"session_id\":" + jsonQuote(sessionId) + ","
                + "\"steps_sha256\":" + jsonQuote(stepsSha256) + ","
                + "\"target_device_spki_sha256\":" + jsonQuote(targetDeviceSpkiSha256) + ","
                + "\"target_nickname\":" + jsonQuote(targetNickname) + ","
                + "\"target_slot\":" + jsonQuote(targetSlot) + ","
                + "\"task_id\":" + jsonQuote(taskId) + ","
                + "\"v\":" + v
                + "}";
        return json.getBytes(StandardCharsets.UTF_8);
    }

    private static String jsonQuote(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 4);
        VerifierJson.quoteString(sb, s);
        return sb.toString();
    }

    private static byte[] buildSignatureTranscript(
            byte[] prefix, byte[] aad, byte[] iv, byte[] ciphertext, byte[] tag
    ) {
        int total = prefix.length + 16 + aad.length + iv.length + ciphertext.length + tag.length;
        ByteBuffer buf = ByteBuffer.allocate(total);
        buf.put(prefix);
        buf.putInt(aad.length).put(aad);
        buf.putInt(iv.length).put(iv);
        buf.putInt(ciphertext.length).put(ciphertext);
        buf.putInt(tag.length).put(tag);
        return buf.array();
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

    static boolean constantTimeEqualsAscii(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static String strVal(Object o, String fallback) {
        return o == null ? fallback : String.valueOf(o);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static final class VerifierJson {
        private VerifierJson() {}

        static Object parse(String raw) {
            if (raw == null) {
                throw new IllegalArgumentException("JSON input cannot be null");
            }
            Parser p = new Parser(raw);
            Object val = p.readValue();
            p.skipWs();
            if (p.pos != p.src.length()) {
                throw new IllegalArgumentException("Trailing characters after JSON value at index " + p.pos);
            }
            return val;
        }

        static String canonicalize(Object value) {
            return stringify(value, true);
        }

        @SuppressWarnings("unchecked")
        static String stringify(Object value, boolean sortKeys) {
            StringBuilder sb = new StringBuilder();
            writeJson(sb, value, sortKeys);
            return sb.toString();
        }

        @SuppressWarnings("unchecked")
        private static void writeJson(StringBuilder sb, Object value, boolean sortKeys) {
            if (value == null) {
                sb.append("null");
                return;
            }
            if (value instanceof Boolean) {
                sb.append(((Boolean) value) ? "true" : "false");
                return;
            }
            if (value instanceof Number) {
                sb.append(value.toString());
                return;
            }
            if (value instanceof String) {
                quoteString(sb, (String) value);
                return;
            }
            if (value instanceof List) {
                List<?> list = (List<?>) value;
                sb.append('[');
                for (int i = 0; i < list.size(); i++) {
                    if (i > 0) sb.append(',');
                    writeJson(sb, list.get(i), sortKeys);
                }
                sb.append(']');
                return;
            }
            if (value instanceof Map) {
                Map<String, Object> rawMap = (Map<String, Object>) value;
                Map<String, Object> iterMap = sortKeys ? new TreeMap<>(rawMap) : rawMap;
                sb.append('{');
                boolean first = true;
                for (Map.Entry<String, Object> e : iterMap.entrySet()) {
                    if (!first) sb.append(',');
                    first = false;
                    quoteString(sb, e.getKey());
                    sb.append(':');
                    writeJson(sb, e.getValue(), sortKeys);
                }
                sb.append('}');
                return;
            }
            quoteString(sb, String.valueOf(value));
        }

        static void quoteString(StringBuilder sb, String s) {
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
        }

        private static final class Parser {
            final String src;
            int pos = 0;

            Parser(String src) {
                this.src = src;
            }

            void skipWs() {
                while (pos < src.length()) {
                    char c = src.charAt(pos);
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                        pos++;
                    } else {
                        break;
                    }
                }
            }

            Object readValue() {
                skipWs();
                if (pos >= src.length()) {
                    throw new IllegalArgumentException("Unexpected end of JSON");
                }
                char c = src.charAt(pos);
                if (c == '{') return readObject();
                if (c == '[') return readArray();
                if (c == '"') return readString();
                if (c == 't' || c == 'f') return readBoolean();
                if (c == 'n') return readNull();
                if (c == '-' || (c >= '0' && c <= '9')) return readNumber();
                throw new IllegalArgumentException("Unexpected char '" + c + "' at " + pos);
            }

            Map<String, Object> readObject() {
                pos++; // '{'
                Map<String, Object> map = new LinkedHashMap<>();
                skipWs();
                if (pos < src.length() && src.charAt(pos) == '}') {
                    pos++;
                    return map;
                }
                while (true) {
                    skipWs();
                    String key = readString();
                    skipWs();
                    if (pos >= src.length() || src.charAt(pos) != ':') {
                        throw new IllegalArgumentException("Expected ':' at " + pos);
                    }
                    pos++;
                    Object val = readValue();
                    map.put(key, val);
                    skipWs();
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated JSON object");
                    }
                    char sep = src.charAt(pos++);
                    if (sep == '}') break;
                    if (sep != ',') {
                        throw new IllegalArgumentException("Expected ',' or '}' at " + (pos - 1));
                    }
                }
                return map;
            }

            List<Object> readArray() {
                pos++; // '['
                List<Object> list = new ArrayList<>();
                skipWs();
                if (pos < src.length() && src.charAt(pos) == ']') {
                    pos++;
                    return list;
                }
                while (true) {
                    list.add(readValue());
                    skipWs();
                    if (pos >= src.length()) {
                        throw new IllegalArgumentException("Unterminated JSON array");
                    }
                    char sep = src.charAt(pos++);
                    if (sep == ']') break;
                    if (sep != ',') {
                        throw new IllegalArgumentException("Expected ',' or ']' at " + (pos - 1));
                    }
                }
                return list;
            }

            String readString() {
                if (pos >= src.length() || src.charAt(pos) != '"') {
                    throw new IllegalArgumentException("Expected '\"' at " + pos);
                }
                pos++;
                StringBuilder sb = new StringBuilder();
                while (pos < src.length()) {
                    char c = src.charAt(pos++);
                    if (c == '"') {
                        return sb.toString();
                    }
                    if (c == '\\') {
                        if (pos >= src.length()) {
                            throw new IllegalArgumentException("Unterminated string escape");
                        }
                        char esc = src.charAt(pos++);
                        switch (esc) {
                            case '"': sb.append('"'); break;
                            case '\\': sb.append('\\'); break;
                            case '/': sb.append('/'); break;
                            case 'b': sb.append('\b'); break;
                            case 'f': sb.append('\f'); break;
                            case 'n': sb.append('\n'); break;
                            case 'r': sb.append('\r'); break;
                            case 't': sb.append('\t'); break;
                            case 'u':
                                if (pos + 4 > src.length()) {
                                    throw new IllegalArgumentException("Invalid \\uXXXX escape");
                                }
                                int cp = Integer.parseInt(src.substring(pos, pos + 4), 16);
                                sb.append((char) cp);
                                pos += 4;
                                break;
                            default:
                                throw new IllegalArgumentException("Invalid escape \\" + esc);
                        }
                    } else {
                        sb.append(c);
                    }
                }
                throw new IllegalArgumentException("Unterminated JSON string");
            }

            Boolean readBoolean() {
                if (src.startsWith("true", pos)) {
                    pos += 4;
                    return Boolean.TRUE;
                }
                if (src.startsWith("false", pos)) {
                    pos += 5;
                    return Boolean.FALSE;
                }
                throw new IllegalArgumentException("Invalid boolean token at " + pos);
            }

            Object readNull() {
                if (src.startsWith("null", pos)) {
                    pos += 4;
                    return null;
                }
                throw new IllegalArgumentException("Invalid null token at " + pos);
            }

            Number readNumber() {
                int start = pos;
                boolean isFloat = false;
                if (src.charAt(pos) == '-') pos++;
                while (pos < src.length()) {
                    char c = src.charAt(pos);
                    if (c >= '0' && c <= '9') {
                        pos++;
                    } else if (c == '.' || c == 'e' || c == 'E' || c == '+') {
                        isFloat = true;
                        pos++;
                    } else {
                        break;
                    }
                }
                String tok = src.substring(start, pos);
                if (isFloat) { return Double.valueOf(tok); }
                try {
                    return Long.valueOf(tok);
                } catch (NumberFormatException ignored) {
                    return new BigInteger(tok);
                }
            }
        }
    }

}
