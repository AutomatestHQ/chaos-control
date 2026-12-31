package org.automatest.chaoscontrol;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-JDK-17 Cross-OS E2EE Bidirectional File Transfer client contract, crypto envelope,
 * path-confinement / secret-path firewall, and Caliber v2.1 progress formatter (#410).
 *
 * <p>Zero Android runtime imports so unit tests compile and execute directly under JDK 17.
 */
final class FileTransferClient {
    static final int MAX_CHUNK_RAW_BYTES = 256 * 1024; // 256 KiB
    static final int MAX_ENCRYPTED_FRAME_BYTES = 512 * 1024;
    static final long DEFAULT_MAX_FILE_SIZE_BYTES = 256L * 1024L * 1024L;
    static final String E2EE_ALG = "AES-256-GCM";

    static final String ERR_PATH_FORBIDDEN = "PATH_FORBIDDEN";
    static final String ERR_SYMLINK_REFUSED = "SYMLINK_REFUSED";
    static final String ERR_SECRET_PATH_BLOCKED = "SECRET_PATH_BLOCKED";
    static final String ERR_HASH_MISMATCH = "HASH_MISMATCH";
    static final String ERR_SIZE_LIMIT_EXCEEDED = "SIZE_LIMIT_EXCEEDED";
    static final String ERR_CANCELLED = "CANCELLED";

    private static final SecureRandom RNG = new SecureRandom();

    private static final Set<String> SECRET_DIR_NAMES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".chaos-control", "secrets", ".secrets"
    )));

    private static final Set<String> SECRET_FILE_NAMES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            ".env", "credentials", "credentials.json", "secrets.json", "vault.json",
            "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", "known_hosts",
            ".netrc", ".npmrc", ".pypirc", "shadow", "passwd", "sam"
    )));

    private static final String[] SECRET_EXTENSIONS = new String[]{
            ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".ovpn", ".ppk"
    };

    private FileTransferClient() {}

    static final class EncryptedChunk {
        final String e2eeAlg;
        final String nonceB64;
        final String ciphertextB64;
        final String chunkSha256;
        final int rawLen;

        EncryptedChunk(String e2eeAlg, String nonceB64, String ciphertextB64, String chunkSha256, int rawLen) {
            this.e2eeAlg = e2eeAlg;
            this.nonceB64 = nonceB64;
            this.ciphertextB64 = ciphertextB64;
            this.chunkSha256 = chunkSha256;
            this.rawLen = rawLen;
        }
    }

    static byte[] buildChunkAad(String transferId, int seq) {
        return ("file.chunk|" + transferId + "|" + seq).getBytes(StandardCharsets.UTF_8);
    }

    static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(data == null ? new byte[0] : data);
            StringBuilder sb = new StringBuilder(64);
            for (byte b : dig) {
                sb.append(String.format(Locale.US, "%02x", b & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static EncryptedChunk encryptChunk(byte[] e2eeKey, String transferId, int seq, byte[] rawBytes) throws Exception {
        if (e2eeKey == null || e2eeKey.length != 32) {
            throw new SecurityException("E2EE_REQUIRED: 32-byte AES-256-GCM key required");
        }
        byte[] payload = rawBytes == null ? new byte[0] : rawBytes;
        if (payload.length > MAX_CHUNK_RAW_BYTES) {
            throw new IllegalArgumentException(ERR_SIZE_LIMIT_EXCEEDED + ": chunk exceeds 256 KiB");
        }
        byte[] iv = new byte[12];
        RNG.nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(e2eeKey, "AES"), new GCMParameterSpec(128, iv));
        cipher.updateAAD(buildChunkAad(transferId, seq));
        byte[] ct = cipher.doFinal(payload);
        return new EncryptedChunk(
                E2EE_ALG,
                Base64.getEncoder().encodeToString(iv),
                Base64.getEncoder().encodeToString(ct),
                sha256Hex(payload),
                payload.length
        );
    }

    static byte[] decryptChunk(
            byte[] e2eeKey,
            String transferId,
            int seq,
            String nonceB64,
            String ciphertextB64,
            String expectedChunkSha256
    ) throws Exception {
        if (e2eeKey == null || e2eeKey.length != 32) {
            throw new SecurityException("E2EE_REQUIRED: 32-byte AES-256-GCM key required");
        }
        if (nonceB64 == null || ciphertextB64 == null || ciphertextB64.length() > MAX_ENCRYPTED_FRAME_BYTES) {
            throw new SecurityException(ERR_SIZE_LIMIT_EXCEEDED + ": invalid or oversized chunk frame");
        }
        byte[] iv = Base64.getDecoder().decode(nonceB64);
        byte[] ct = Base64.getDecoder().decode(ciphertextB64);
        if (iv.length != 12 || ct.length < 16) {
            throw new SecurityException(ERR_HASH_MISMATCH + ": invalid AES-GCM nonce/tag");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(e2eeKey, "AES"), new GCMParameterSpec(128, iv));
        cipher.updateAAD(buildChunkAad(transferId, seq));
        byte[] raw = cipher.doFinal(ct);
        if (raw.length > MAX_CHUNK_RAW_BYTES) {
            throw new SecurityException(ERR_SIZE_LIMIT_EXCEEDED + ": decrypted chunk exceeds 256 KiB");
        }
        if (expectedChunkSha256 != null && !expectedChunkSha256.trim().isEmpty()) {
            String actual = sha256Hex(raw);
            if (!MessageDigest.isEqual(
                    actual.getBytes(StandardCharsets.US_ASCII),
                    expectedChunkSha256.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII))) {
                throw new SecurityException(ERR_HASH_MISMATCH + ": chunk SHA-256 mismatch");
            }
        }
        return raw;
    }

    static String computeFileRequestMac(
            byte[] e2eeKey,
            String verb,
            String targetHost,
            String viewerSpkiSha256,
            String requestId,
            String transferId,
            String seq,
            String path,
            String filename,
            String size,
            String sha256,
            String chunkSha256
    ) throws Exception {
        if (e2eeKey == null || e2eeKey.length != 32) {
            throw new SecurityException("E2EE_REQUIRED: 32-byte key required for file request MAC");
        }
        javax.crypto.Mac kdf = javax.crypto.Mac.getInstance("HmacSHA256");
        kdf.init(new SecretKeySpec(e2eeKey, "HmacSHA256"));
        byte[] macKey = kdf.doFinal("chaos-file-req-mac/v1".getBytes(StandardCharsets.UTF_8));
        String[] fields = new String[]{
                safeTrim(verb).toLowerCase(Locale.ROOT),
                safeTrim(targetHost),
                safeTrim(viewerSpkiSha256).toLowerCase(Locale.ROOT),
                safeTrim(requestId),
                safeTrim(transferId),
                safeTrim(seq),
                safeTrim(path),
                safeTrim(filename),
                safeTrim(size),
                safeTrim(sha256).toLowerCase(Locale.ROOT),
                safeTrim(chunkSha256).toLowerCase(Locale.ROOT),
        };
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        mac.update("file.req/v1\n".getBytes(StandardCharsets.US_ASCII));
        for (String fval : fields) {
            byte[] fb = fval.getBytes(StandardCharsets.UTF_8);
            mac.update((fb.length + ":").getBytes(StandardCharsets.US_ASCII));
            mac.update(fb);
            mac.update((byte) '\n');
        }
        byte[] dig = mac.doFinal();
        StringBuilder sb = new StringBuilder(64);
        for (byte b : dig) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }

    private static String stripTrailingDotsAndSpaces(String seg) {
        int end = seg.length();
        while (end > 0 && (seg.charAt(end - 1) == '.' || seg.charAt(end - 1) == ' ')) {
            end--;
        }
        return seg.substring(0, end);
    }

    static boolean isSecretPath(String rawPath) {
        if (rawPath == null || rawPath.trim().isEmpty()) {
            return false;
        }
        String norm = rawPath.replace('\\', '/');
        String[] parts = norm.split("/");
        String prev = "";
        int lastNonEmpty = -1;
        for (int i = 0; i < parts.length; i++) {
            if (!parts[i].trim().isEmpty()) {
                lastNonEmpty = i;
            }
        }
        for (int i = 0; i < parts.length; i++) {
            String seg = stripTrailingDotsAndSpaces(parts[i].trim()).toLowerCase(Locale.ROOT);
            if (seg.isEmpty()) {
                continue;
            }
            if (SECRET_DIR_NAMES.contains(seg)) {
                return true;
            }
            if ("secrets".equals(seg) && prev.contains("chaos")) {
                return true;
            }
            if (i == lastNonEmpty) {
                if (SECRET_FILE_NAMES.contains(seg)
                        || seg.startsWith(".env.")
                        || seg.startsWith("id_rsa")
                        || seg.startsWith("id_dsa")
                        || seg.startsWith("id_ed25519")
                        || seg.startsWith("id_ecdsa")) {
                    return true;
                }
                for (String ext : SECRET_EXTENSIONS) {
                    if (seg.endsWith(ext)) {
                        return true;
                    }
                }
            }
            prev = seg;
        }
        return false;
    }

    static String validateUploadFilename(String rawName) {
        if (rawName == null) {
            return null;
        }
        String cleaned = rawName.trim();
        if (cleaned.isEmpty() || cleaned.length() > 200) {
            return null;
        }
        for (int i = 0; i < cleaned.length(); i++) {
            char c = cleaned.charAt(i);
            if (c < 32 || c == 127 || c == '/' || c == '\\' || c == ':') {
                return null;
            }
        }
        if (".".equals(cleaned) || "..".equals(cleaned) || cleaned.contains("..")) {
            return null;
        }
        if (isSecretPath(cleaned)) {
            return null;
        }
        return cleaned;
    }

    static String sanitizeRemotePathOrError(String rawPath) {
        if (rawPath == null || rawPath.trim().isEmpty()) {
            return ERR_PATH_FORBIDDEN;
        }
        String s = rawPath.trim();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 32 || c == 127) {
                return ERR_PATH_FORBIDDEN;
            }
        }
        String colonCheck = (s.length() >= 2 && Character.isLetter(s.charAt(0)) && s.charAt(1) == ':')
                ? s.substring(2)
                : s;
        if (colonCheck.indexOf(':') >= 0) {
            return ERR_PATH_FORBIDDEN;
        }
        String norm = s.replace('\\', '/');
        for (String seg : norm.split("/")) {
            if ("..".equals(seg)) {
                return ERR_PATH_FORBIDDEN;
            }
        }
        if (isSecretPath(norm)) {
            return ERR_SECRET_PATH_BLOCKED;
        }
        return null;
    }

    /**
     * Caliber v2.1 tabular-nums progress label formatter (e.g. `42% • 2.1 MB / 5.0 MB`).
     */
    static String formatProgressLabel(long transferredBytes, long totalBytes) {
        long safeXfer = Math.max(0L, transferredBytes);
        long safeTotal = Math.max(0L, totalBytes);
        int pct = safeTotal == 0L
                ? 100
                : (int) Math.max(0L, Math.min(100L, (safeXfer * 100L) / safeTotal));
        return String.format(Locale.US, "%d%% • %s / %s", pct, formatHumanBytes(safeXfer), formatHumanBytes(safeTotal));
    }

    static String formatHumanBytes(long bytes) {
        long b = Math.max(0L, bytes);
        if (b < 1024L) {
            return b + " B";
        }
        if (b < 1024L * 1024L) {
            return String.format(Locale.US, "%.1f KB", b / 1024.0);
        }
        if (b < 1024L * 1024L * 1024L) {
            return String.format(Locale.US, "%.1f MB", b / (1024.0 * 1024.0));
        }
        return String.format(Locale.US, "%.2f GB", b / (1024.0 * 1024.0 * 1024.0));
    }
}
