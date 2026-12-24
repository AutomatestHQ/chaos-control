package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Compile-time Owner-Locked Admission Configuration for ChaosControl v4.0.1.
 *
 * Committed git source MUST remain unsealed (SEALED_MODE = false, REPLACE_WITH_* placeholders).
 * Local sealed builds materialized by `scripts/chaos_control.py init-and-seal` inject the
 * owner's stretched PBKDF2-HMAC-SHA256 identity digest, public ECDSA P-256 SPKI key, and
 * dual-pin Relay SPKI digests inside an isolated scratch build directory.
 */
public final class SealedConfig {
    public static final boolean SEALED_MODE = false;
    public static final String DEVICE_NICKNAME = "phone";

    public static final String OWNER_SUB_PBKDF2_SHA256 = "REPLACE_WITH_OWNER_SUB_PBKDF2_SHA256";
    public static final String OWNER_ECDSA_SPKI_B64 = "REPLACE_WITH_OWNER_ECDSA_SPKI_B64";
    public static final String RELAY_SPKI_PIN_SHA256 = "REPLACE_WITH_RELAY_SPKI_PIN_SHA256";
    public static final String RELAY_NEXT_SPKI_PIN_SHA256 = "REPLACE_WITH_RELAY_NEXT_SPKI_PIN_SHA256";
    public static final String QUEUE_FOLDER_HASH = "REPLACE_WITH_QUEUE_FOLDER_HASH";

    private SealedConfig() {}

    /**
     * Fail-closed startup & envelope admission guard (EX_CONFIG = 78).
     */
    public static void assertSealedOrThrow() {
        if (!SEALED_MODE
                || isPlaceholder(OWNER_SUB_PBKDF2_SHA256)
                || isPlaceholder(OWNER_ECDSA_SPKI_B64)
                || isPlaceholder(RELAY_SPKI_PIN_SHA256)
                || isPlaceholder(RELAY_NEXT_SPKI_PIN_SHA256)
                || isPlaceholder(QUEUE_FOLDER_HASH)) {
            throw new SecurityException("EX_CONFIG(78): Unsealed template APK refuses execution");
        }
    }

    private static boolean isPlaceholder(String value) {
        return value == null || value.trim().isEmpty() || value.contains("REPLACE_WITH_");
    }

    /**
     * Constant-time dual-pin SPKI verification supporting zero-downtime certificate rotation.
     */
    public static boolean isRelaySpkiAllowed(byte[] serverSpkiDer) {
        assertSealedOrThrow();
        if (serverSpkiDer == null || serverSpkiDer.length == 0) {
            return false;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(serverSpkiDer);
            byte[] hexBytes = toLowerHex(digest).getBytes(StandardCharsets.US_ASCII);
            byte[] pinCurrent = RELAY_SPKI_PIN_SHA256.trim().toLowerCase(Locale.ROOT)
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] pinNext = RELAY_NEXT_SPKI_PIN_SHA256.trim().toLowerCase(Locale.ROOT)
                    .getBytes(StandardCharsets.US_ASCII);
            return MessageDigest.isEqual(hexBytes, pinCurrent)
                    || MessageDigest.isEqual(hexBytes, pinNext);
        } catch (Exception e) {
            return false;
        }
    }

    static String toLowerHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
