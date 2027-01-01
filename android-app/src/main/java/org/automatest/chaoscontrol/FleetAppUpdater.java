package org.automatest.chaoscontrol;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-JDK-17 Cryptographically Verified 1-Tap Fleet App Updater engine (#438 / D5-A).
 *
 * <p>Covers all 4 Chaos Android apps:
 * <ul>
 *   <li>{@code io.shafthq.chaosterm.android} (Chaos Terminal)</li>
 *   <li>{@code com.automatest.chaoshub} (Chaos Hub)</li>
 *   <li>{@code org.automatest.chaosvr} (Chaos VR)</li>
 *   <li>{@code org.automatest.chaoscontrol} (Chaos Control - ALWAYS installed LAST)</li>
 * </ul>
 *
 * <p>Fail-closed cryptographic verification:
 * <ul>
 *   <li>Bounded seek-based reading via {@link RandomAccessFile} (zero 512 MiB OOM risk) and
 *       overflow-safe 64-bit length bounds.</li>
 *   <li>Full APK Signature Scheme v2/v3 cryptographic verification: verifies RSA-4096 key strength,
 *       exact single-signer cert SHA-256 pin match, SubjectPublicKeyInfo match, RSA signature over
 *       {@code signed_data}, AND 1 MiB chunked Merkle content digest across ZIP sections 1, 3, and
 *       patched EOCD section 4.</li>
 * </ul>
 */
public final class FleetAppUpdater {
    public static final String PKG_CHAOS_CONTROL = "org.automatest.chaoscontrol";
    public static final String PKG_CHAOS_TERMINAL = "io.shafthq.chaosterm.android";
    public static final String PKG_CHAOS_HUB = "com.automatest.chaoshub";
    public static final String PKG_CHAOS_VR = "org.automatest.chaosvr";

    public static final int MIN_RSA_KEY_BITS = 4096;
    public static final int MAX_SHA256SUMS_BYTES = 65_536;
    public static final int MAX_MANIFEST_BYTES = 262_144;
    public static final long MAX_APK_VERIFY_BYTES = 512L * 1024L * 1024L;
    private static final int MAX_SIGNING_BLOCK_BYTES = 8 * 1024 * 1024;
    private static final int CHUNK_SIZE_BYTES = 1024 * 1024;

    private static final byte[] APK_SIG_BLOCK_MAGIC =
            "APK Sig Block 42".getBytes(StandardCharsets.US_ASCII);
    private static final int APK_SIG_SCHEME_V2_ID = 0x7109871A;
    private static final int APK_SIG_SCHEME_V3_ID = 0xF05368C0;
    private static final int APK_SIG_SCHEME_V31_ID = 0x1B93AD61;

    private static final int SIG_ALG_RSA_PKCS1_V15_SHA256 = 0x0103;
    private static final int SIG_ALG_RSA_PKCS1_V15_SHA512 = 0x0104;

    private static final Object INSTALL_QUEUE_LOCK = new Object();
    private static int activeInstallSessionId = -1;
    private static Path activeInstallApkPath = null;
    private static Runnable activeOnSuccessNext = null;
    private static Runnable activeOnAbortCleanup = null;
    private static Object pendingConfirmIntent = null;
    private static java.util.function.Predicate<Object> foregroundConfirmDispatcher = null;

    public static void setForegroundConfirmDispatcher(java.util.function.Predicate<Object> dispatcher) {
        synchronized (INSTALL_QUEUE_LOCK) {
            foregroundConfirmDispatcher = dispatcher;
        }
    }

    public static boolean hasActiveInstallSession() {
        synchronized (INSTALL_QUEUE_LOCK) {
            return activeInstallSessionId > 0;
        }
    }

    public static void registerActiveInstallSession(
            int sessionId,
            Path stagedApkPath,
            Runnable onSuccessNext,
            Runnable onAbortCleanup) {
        if (sessionId <= 0) {
            throw new IllegalArgumentException("Invalid PackageInstaller sessionId: " + sessionId);
        }
        synchronized (INSTALL_QUEUE_LOCK) {
            if (activeInstallSessionId > 0) {
                throw new IllegalStateException("A fleet install session is already active: " + activeInstallSessionId);
            }
            activeInstallSessionId = sessionId;
            activeInstallApkPath = stagedApkPath;
            activeOnSuccessNext = onSuccessNext;
            activeOnAbortCleanup = onAbortCleanup;
            pendingConfirmIntent = null;
        }
    }

    public static boolean isActiveInstallSession(int sessionId) {
        synchronized (INSTALL_QUEUE_LOCK) {
            return sessionId > 0 && activeInstallSessionId == sessionId;
        }
    }

    public static boolean dispatchConfirmIntentToForeground(int sessionId, Object confirmIntent) {
        java.util.function.Predicate<Object> dispatcher;
        synchronized (INSTALL_QUEUE_LOCK) {
            if (sessionId <= 0 || activeInstallSessionId != sessionId || foregroundConfirmDispatcher == null) {
                return false;
            }
            dispatcher = foregroundConfirmDispatcher;
        }
        try {
            return dispatcher.test(confirmIntent);
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean storePendingConfirmIntent(int sessionId, Object confirmIntent) {
        synchronized (INSTALL_QUEUE_LOCK) {
            if (sessionId <= 0 || activeInstallSessionId != sessionId || confirmIntent == null) {
                return false;
            }
            pendingConfirmIntent = confirmIntent;
            return true;
        }
    }

    public static Object consumePendingConfirmIntent() {
        synchronized (INSTALL_QUEUE_LOCK) {
            if (activeInstallSessionId <= 0) {
                pendingConfirmIntent = null;
                return null;
            }
            Object intent = pendingConfirmIntent;
            pendingConfirmIntent = null;
            return intent;
        }
    }

    public static boolean completeActiveInstallSession(int sessionId, boolean succeeded) {
        Path finishedApk;
        Runnable nextStep;
        synchronized (INSTALL_QUEUE_LOCK) {
            if (sessionId <= 0 || activeInstallSessionId != sessionId) {
                return false;
            }
            finishedApk = activeInstallApkPath;
            nextStep = succeeded ? activeOnSuccessNext : activeOnAbortCleanup;
            activeInstallSessionId = -1;
            activeInstallApkPath = null;
            activeOnSuccessNext = null;
            activeOnAbortCleanup = null;
            pendingConfirmIntent = null;
        }
        if (finishedApk != null) {
            try {
                Files.deleteIfExists(finishedApk);
            } catch (Throwable ignored) {
            }
        }
        if (nextStep != null) {
            nextStep.run();
        }
        return true;
    }

    public static void clearActiveInstallSessionIfMatches(int sessionId) {
        synchronized (INSTALL_QUEUE_LOCK) {
            if (sessionId > 0 && activeInstallSessionId == sessionId) {
                activeInstallSessionId = -1;
                activeInstallApkPath = null;
                activeOnSuccessNext = null;
                activeOnAbortCleanup = null;
                pendingConfirmIntent = null;
            }
        }
    }

    private static final LocalDate CALVER_EPOCH = LocalDate.of(2026, 1, 1);
    private static final DateTimeFormatter CALVER_DATE_FMT = DateTimeFormatter.ofPattern("yyyyMMdd", Locale.ROOT);
    private static final Pattern CALVER_PATTERN = Pattern.compile("^([1-9]\\d*)\\.(\\d{8})\\.(0|[1-9]\\d*)$");
    private static final Pattern HEX64_PATTERN = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern SAFE_FILENAME_PATTERN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$");
    private static final Pattern SHA256_LINE_PATTERN = Pattern.compile("^([0-9a-fA-F]{64})\\s+\\*?([^\\s/\\\\]+)$");

    public static final class AppDescriptor {
        public final String packageName;
        public final String displayName;
        public final String appSlug;
        public final boolean installLast;

        AppDescriptor(String packageName, String displayName, String appSlug, boolean installLast) {
            this.packageName = packageName;
            this.displayName = displayName;
            this.appSlug = appSlug;
            this.installLast = installLast;
        }
    }

    public static final List<AppDescriptor> FLEET_APPS = Collections.unmodifiableList(Arrays.asList(
            new AppDescriptor(PKG_CHAOS_TERMINAL, "Chaos Terminal", "chaos-terminal", false),
            new AppDescriptor(PKG_CHAOS_HUB, "Chaos Hub", "chaos-hub", false),
            new AppDescriptor(PKG_CHAOS_VR, "Chaos VR", "chaos-vr", false),
            new AppDescriptor(PKG_CHAOS_CONTROL, "Chaos Control", "chaos-control", true)
    ));

    private static final Map<String, AppDescriptor> BY_PACKAGE;
    private static final Map<String, Integer> ORDER_INDEX;

    static {
        Map<String, AppDescriptor> m = new LinkedHashMap<>();
        Map<String, Integer> idx = new LinkedHashMap<>();
        for (int i = 0; i < FLEET_APPS.size(); i++) {
            AppDescriptor d = FLEET_APPS.get(i);
            m.put(d.packageName, d);
            idx.put(d.packageName, i);
        }
        BY_PACKAGE = Collections.unmodifiableMap(m);
        ORDER_INDEX = Collections.unmodifiableMap(idx);
    }

    public enum UpdateStatus {
        UPDATE_AVAILABLE("UPDATE AVAILABLE", true),
        NOT_INSTALLED("INSTALL AVAILABLE", true),
        UP_TO_DATE("UP TO DATE", false),
        DOWNGRADE_BLOCKED("DOWNGRADE BLOCKED", false),
        MANIFEST_MISSING("UNAVAILABLE", false);

        public final String pillLabel;
        public final boolean eligibleForInstall;

        UpdateStatus(String pillLabel, boolean eligibleForInstall) {
            this.pillLabel = pillLabel;
            this.eligibleForInstall = eligibleForInstall;
        }
    }

    public static final class VerificationException extends SecurityException {
        public final String errorCode;

        public VerificationException(String errorCode, String message) {
            super(errorCode + ": " + message);
            this.errorCode = errorCode;
        }
    }

    public static final class AppReleaseSpec {
        public final String packageName;
        public final String displayName;
        public final String appSlug;
        public final String versionName;
        public final long versionCode;
        public final String apkFilename;
        public final String apkSha256;
        public final String signerCertSha256;
        public final boolean installLast;

        public AppReleaseSpec(
                String packageName,
                String displayName,
                String appSlug,
                String versionName,
                long versionCode,
                String apkFilename,
                String apkSha256,
                String signerCertSha256,
                boolean installLast) {
            this.packageName = packageName;
            this.displayName = displayName;
            this.appSlug = appSlug;
            this.versionName = versionName;
            this.versionCode = versionCode;
            this.apkFilename = apkFilename;
            this.apkSha256 = apkSha256;
            this.signerCertSha256 = signerCertSha256;
            this.installLast = installLast;
        }
    }

    public static final class InstalledAppInfo {
        public final String packageName;
        public final String versionName;
        public final long versionCode;

        public InstalledAppInfo(String packageName, String versionName, long versionCode) {
            this.packageName = packageName;
            this.versionName = versionName == null ? "" : versionName.trim();
            this.versionCode = Math.max(0L, versionCode);
        }
    }

    public static final class AppComparison {
        public final AppDescriptor descriptor;
        public final InstalledAppInfo installed;
        public final AppReleaseSpec latest;
        public final UpdateStatus status;

        AppComparison(AppDescriptor descriptor, InstalledAppInfo installed, AppReleaseSpec latest, UpdateStatus status) {
            this.descriptor = descriptor;
            this.installed = installed;
            this.latest = latest;
            this.status = status;
        }
    }

    public static final class VerifiedApkResult {
        public final String packageName;
        public final String versionName;
        public final long versionCode;
        public final String apkSha256;
        public final String signerCertSha256;
        public final int rsaKeyBits;
        public final boolean installLast;

        VerifiedApkResult(
                String packageName,
                String versionName,
                long versionCode,
                String apkSha256,
                String signerCertSha256,
                int rsaKeyBits,
                boolean installLast) {
            this.packageName = packageName;
            this.versionName = versionName;
            this.versionCode = versionCode;
            this.apkSha256 = apkSha256;
            this.signerCertSha256 = signerCertSha256;
            this.rsaKeyBits = rsaKeyBits;
            this.installLast = installLast;
        }
    }

    public interface InstallSessionDispatcher {
        void dispatchUserConsentedInstall(AppReleaseSpec release, Path verifiedApkPath, boolean isSelfUpdate) throws Exception;
    }

    private FleetAppUpdater() {}

    public static boolean isFleetPackage(String packageName) {
        return packageName != null && BY_PACKAGE.containsKey(packageName.trim());
    }

    public static String normalizeHex64(String raw, String errorCode, String fieldName) {
        if (raw == null) {
            throw new VerificationException(errorCode, fieldName + " is required");
        }
        String clean = raw.trim().toLowerCase(Locale.ROOT).replace(":", "");
        if (!HEX64_PATTERN.matcher(clean).matches()) {
            throw new VerificationException(errorCode, fieldName + " must be 64 lowercase hex characters");
        }
        return clean;
    }

    public static String validateApkFilename(String raw) {
        if (raw == null) {
            throw new VerificationException("INVALID_MANIFEST", "apk_filename is required");
        }
        String name = raw.trim();
        if (name.isEmpty()
                || name.contains("..")
                || name.contains("/")
                || name.contains("\\")
                || !name.toLowerCase(Locale.ROOT).endsWith(".apk")
                || !SAFE_FILENAME_PATTERN.matcher(name).matches()) {
            throw new VerificationException("INVALID_MANIFEST", "Unsafe apk_filename: " + name);
        }
        return name;
    }

    /** Strictly parse SHA256SUMS.txt into filename -> lowercase hex digest. */
    public static Map<String, String> parseSha256Sums(String text) {
        if (text == null) {
            throw new VerificationException("INVALID_SHA256SUMS", "SHA256SUMS.txt is null");
        }
        if (text.getBytes(StandardCharsets.UTF_8).length > MAX_SHA256SUMS_BYTES) {
            throw new VerificationException("INVALID_SHA256SUMS", "SHA256SUMS.txt exceeds size limit");
        }
        Map<String, String> out = new LinkedHashMap<>();
        String[] lines = text.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            Matcher m = SHA256_LINE_PATTERN.matcher(line);
            if (!m.matches()) {
                throw new VerificationException("INVALID_SHA256SUMS", "Malformed line " + (i + 1));
            }
            String digest = m.group(1).toLowerCase(Locale.ROOT);
            String filename = m.group(2).trim();
            if (filename.contains("..") || !SAFE_FILENAME_PATTERN.matcher(filename).matches()) {
                throw new VerificationException("INVALID_SHA256SUMS", "Unsafe filename: " + filename);
            }
            if (out.containsKey(filename)) {
                throw new VerificationException("INVALID_SHA256SUMS", "Duplicate entry: " + filename);
            }
            out.put(filename, digest);
        }
        if (out.isEmpty()) {
            throw new VerificationException("INVALID_SHA256SUMS", "SHA256SUMS.txt contains zero entries");
        }
        return Collections.unmodifiableMap(out);
    }

    /** Parse a flat-latest private fleet manifest JSON string into validated AppReleaseSpecs. */
    public static List<AppReleaseSpec> parseFleetManifestJson(String rawJson) {
        if (rawJson == null || rawJson.trim().isEmpty()) {
            throw new VerificationException("INVALID_MANIFEST", "Manifest JSON is empty");
        }
        if (rawJson.getBytes(StandardCharsets.UTF_8).length > MAX_MANIFEST_BYTES) {
            throw new VerificationException("INVALID_MANIFEST", "Manifest JSON exceeds size limit");
        }
        Object parsed = new MiniJsonParser(rawJson).parseRoot();
        if (!(parsed instanceof Map)) {
            throw new VerificationException("INVALID_MANIFEST", "Manifest root must be a JSON object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> root = (Map<String, Object>) parsed;
        Object rawApps = root.get("apps");
        if (!(rawApps instanceof List) || ((List<?>) rawApps).isEmpty()) {
            throw new VerificationException("INVALID_MANIFEST", "Manifest 'apps' must be a non-empty array");
        }
        List<AppReleaseSpec> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (Object elem : (List<?>) rawApps) {
            if (!(elem instanceof Map)) {
                throw new VerificationException("INVALID_MANIFEST", "Manifest app entry must be an object");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> item = (Map<String, Object>) elem;
            String pkg = optString(item, "package_name");
            AppDescriptor desc = BY_PACKAGE.get(pkg);
            if (desc == null) {
                throw new VerificationException("UNKNOWN_PACKAGE", "Package not in Chaos fleet: " + pkg);
            }
            if (!seen.add(pkg)) {
                throw new VerificationException("INVALID_MANIFEST", "Duplicate package in manifest: " + pkg);
            }
            String ver = optString(item, "version_name");
            if (ver.isEmpty()) {
                ver = optString(item, "version");
            }
            if (ver.startsWith("v")) {
                ver = ver.substring(1);
            }
            if (ver.isEmpty() || !ver.matches("^[0-9]+\\.[0-9]+\\.[0-9]+$")) {
                throw new VerificationException("INVALID_MANIFEST", "Invalid version_name for " + pkg + ": " + ver);
            }
            long vc = requireStrictPositiveLong(item, "version_code", "android_version_code");
            verifyCalVerBijectionIfApplicable(ver, vc, pkg);
            String apkFile = validateApkFilename(optString(item, "apk_filename"));
            String apkSha = normalizeHex64(optString(item, "apk_sha256"), "INVALID_MANIFEST", "apk_sha256");
            String signerSha = normalizeHex64(optString(item, "signer_cert_sha256"), "SIGNER_UNPINNED", "signer_cert_sha256");
            out.add(new AppReleaseSpec(
                    pkg,
                    desc.displayName,
                    desc.appSlug,
                    ver,
                    vc,
                    apkFile,
                    apkSha,
                    signerSha,
                    desc.installLast
            ));
        }
        return Collections.unmodifiableList(out);
    }

    private static void verifyCalVerBijectionIfApplicable(String ver, long vc, String pkg) {
        Matcher m = CALVER_PATTERN.matcher(ver);
        if (!m.matches()) {
            return;
        }
        long major = Long.parseLong(m.group(1));
        String dateStr = m.group(2);
        long index = Long.parseLong(m.group(3));
        if (index < 0L || index > 999L) {
            throw new VerificationException("INVALID_MANIFEST", "CalVer index out of range for " + pkg);
        }
        LocalDate d;
        try {
            d = LocalDate.parse(dateStr, CALVER_DATE_FMT);
        } catch (Exception e) {
            throw new VerificationException("INVALID_MANIFEST", "Invalid CalVer date for " + pkg + ": " + dateStr);
        }
        long days = ChronoUnit.DAYS.between(CALVER_EPOCH, d);
        if (days < 0L || days > 99_999L) {
            throw new VerificationException("INVALID_MANIFEST", "CalVer date outside epoch window for " + pkg);
        }
        long expected = major * 100_000_000L + days * 1_000L + index;
        if (vc != expected) {
            throw new VerificationException(
                    "INVALID_MANIFEST",
                    "version_code " + vc + " != CalVer bijection " + expected + " for " + pkg);
        }
    }

    /** Compare installed apps vs latest fleet releases across all 4 Chaos apps. */
    public static List<AppComparison> compareInstalledVsLatest(
            List<AppReleaseSpec> releases,
            Map<String, InstalledAppInfo> installedByPackage) {
        Map<String, AppReleaseSpec> byPkg = new LinkedHashMap<>();
        if (releases != null) {
            for (AppReleaseSpec r : releases) {
                byPkg.put(r.packageName, r);
            }
        }
        List<AppComparison> result = new ArrayList<>(FLEET_APPS.size());
        for (AppDescriptor desc : FLEET_APPS) {
            InstalledAppInfo inst = installedByPackage == null ? null : installedByPackage.get(desc.packageName);
            AppReleaseSpec rel = byPkg.get(desc.packageName);
            UpdateStatus status;
            if (rel == null) {
                status = UpdateStatus.MANIFEST_MISSING;
            } else if (inst == null || inst.versionCode <= 0L) {
                status = UpdateStatus.NOT_INSTALLED;
            } else if (rel.versionCode > inst.versionCode) {
                status = UpdateStatus.UPDATE_AVAILABLE;
            } else if (rel.versionCode == inst.versionCode) {
                status = UpdateStatus.UP_TO_DATE;
            } else {
                status = UpdateStatus.DOWNGRADE_BLOCKED;
            }
            result.add(new AppComparison(desc, inst, rel, status));
        }
        return Collections.unmodifiableList(result);
    }

    /** Always schedules org.automatest.chaoscontrol LAST so sibling installs finish first. */
    public static List<AppReleaseSpec> orderInstallQueue(List<AppReleaseSpec> releases) {
        List<AppReleaseSpec> copy = new ArrayList<>(releases);
        copy.sort(Comparator
                .comparingInt((AppReleaseSpec r) -> (r.installLast || PKG_CHAOS_CONTROL.equals(r.packageName)) ? 1 : 0)
                .thenComparingInt(r -> ORDER_INDEX.getOrDefault(r.packageName, 99))
                .thenComparing(r -> r.packageName));
        return Collections.unmodifiableList(copy);
    }

    public static String postUpdateReopenNudgeText(List<AppReleaseSpec> orderedQueue) {
        if (orderedQueue == null) {
            return "";
        }
        for (AppReleaseSpec spec : orderedQueue) {
            if (PKG_CHAOS_CONTROL.equals(spec.packageName)) {
                return "Chaos Control installs last. After Android finishes updating, tap the reopen notification to resume relay.";
            }
        }
        return "";
    }

    /** Compute lowercase SHA-256 of a regular non-symlink file. */
    public static String sha256RegularFile(Path path) throws IOException {
        Objects.requireNonNull(path, "path");
        if (Files.isSymbolicLink(path) || !Files.isRegularFile(path)) {
            throw new VerificationException("SYMLINK_REFUSED", "APK must be a regular non-symlink file");
        }
        long size = Files.size(path);
        if (size <= 0L || size > MAX_APK_VERIFY_BYTES) {
            throw new VerificationException("APK_UNREADABLE", "APK file size out of safe bounds: " + size);
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65_536];
            try (InputStream in = Files.newInputStream(path)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    md.update(buf, 0, n);
                }
            }
            return toLowerHex(md.digest());
        } catch (VerificationException ve) {
            throw ve;
        } catch (Exception e) {
            throw new VerificationException("SHA256_ERROR", "Unable to hash APK: " + e.getClass().getSimpleName());
        }
    }

    /**
     * Fail-closed pre-install verification gate invoked BEFORE Android PackageInstaller.
     *
     * <p>Opens the APK once via {@link RandomAccessFile} (bounded seek reads, zero full-file RAM buffer),
     * verifies allowlist, anti-downgrade, SHA256SUMS.txt cross-check, exact file SHA-256,
     * AND full cryptographic APK Signature Scheme v2/v3 RSA-4096 signature + 1 MiB Merkle digest.
     */
    public static VerifiedApkResult verifyApkBeforeInstall(
            Path apkPath,
            AppReleaseSpec release,
            Map<String, String> sha256Sums,
            long installedVersionCode,
            String pinnedSignerSha256) throws IOException {
        return verifyApkBeforeInstall(apkPath, release, sha256Sums, installedVersionCode, pinnedSignerSha256, false);
    }

    public static VerifiedApkResult verifyApkBeforeInstall(
            Path apkPath,
            AppReleaseSpec release,
            Map<String, String> sha256Sums,
            long installedVersionCode,
            String pinnedSignerSha256,
            boolean allowReinstall) throws IOException {
        Objects.requireNonNull(release, "release");
        if (!isFleetPackage(release.packageName)) {
            throw new VerificationException("UNKNOWN_PACKAGE", "Refusing non-fleet package: " + release.packageName);
        }
        if (installedVersionCode > 0L) {
            if (release.versionCode < installedVersionCode) {
                throw new VerificationException(
                        "DOWNGRADE_REJECTED",
                        "Refusing downgrade for " + release.packageName + " (" + release.versionCode + " < " + installedVersionCode + ")");
            }
            if (!allowReinstall && release.versionCode == installedVersionCode) {
                throw new VerificationException(
                        "ALREADY_INSTALLED",
                        "Version " + release.versionCode + " already installed for " + release.packageName);
            }
        }

        String expectedPin = normalizeHex64(pinnedSignerSha256, "SIGNER_UNPINNED", "pinnedSignerSha256");
        if (!constantTimeHexEquals(release.signerCertSha256, expectedPin)) {
            throw new VerificationException("SIGNER_CERT_MISMATCH", "Manifest signer pin disagrees with app pin");
        }

        if (sha256Sums == null || !sha256Sums.containsKey(release.apkFilename)) {
            throw new VerificationException("SHA256SUMS_MISSING_ENTRY", "APK missing from SHA256SUMS.txt: " + release.apkFilename);
        }
        String sumsDigest = normalizeHex64(sha256Sums.get(release.apkFilename), "INVALID_SHA256SUMS", "sha256sums");
        if (!constantTimeHexEquals(sumsDigest, release.apkSha256)) {
            throw new VerificationException("SHA256_MISMATCH", "Manifest SHA-256 disagrees with SHA256SUMS.txt");
        }

        if (Files.isSymbolicLink(apkPath) || !Files.isRegularFile(apkPath)) {
            throw new VerificationException("SYMLINK_REFUSED", "APK must be a regular non-symlink file");
        }

        try (RandomAccessFile raf = new RandomAccessFile(apkPath.toFile(), "r")) {
            long fileSize = raf.length();
            if (fileSize < 64L || fileSize > MAX_APK_VERIFY_BYTES) {
                throw new VerificationException("APK_UNREADABLE", "APK file size out of safe bounds: " + fileSize);
            }

            String actualSha = sha256FromRaf(raf, fileSize);
            if (!constantTimeHexEquals(actualSha, release.apkSha256)) {
                throw new VerificationException("SHA256_MISMATCH", "APK file SHA-256 mismatch (tampered or corrupt)");
            }

            int matchedBits = verifyApkV2V3CryptoFromRaf(raf, fileSize, expectedPin);
            return new VerifiedApkResult(
                    release.packageName,
                    release.versionName,
                    release.versionCode,
                    actualSha,
                    expectedPin,
                    matchedBits,
                    release.installLast);
        }
    }

    /**
     * End-to-end verified fleet update runner: orders queue (chaos-control last),
     * verifies EVERY APK fail-closed BEFORE dispatching to user-consented PackageInstaller.
     */
    public static List<VerifiedApkResult> runVerifiedFleetUpdate(
            List<AppReleaseSpec> releases,
            Map<String, Path> downloadedApksByPackage,
            Map<String, String> sha256Sums,
            Map<String, InstalledAppInfo> installedByPackage,
            Map<String, String> pinnedSignersByPackage,
            InstallSessionDispatcher dispatcher) throws Exception {
        Objects.requireNonNull(dispatcher, "dispatcher");
        List<AppReleaseSpec> ordered = orderInstallQueue(releases);
        List<VerifiedApkResult> verified = new ArrayList<>(ordered.size());
        for (AppReleaseSpec spec : ordered) {
            Path apk = downloadedApksByPackage.get(spec.packageName);
            if (apk == null) {
                throw new VerificationException("APK_MISSING", "No downloaded APK staged for " + spec.packageName);
            }
            InstalledAppInfo inst = installedByPackage == null ? null : installedByPackage.get(spec.packageName);
            long instVc = inst == null ? 0L : inst.versionCode;
            String pin = pinnedSignersByPackage == null ? null : pinnedSignersByPackage.get(spec.packageName);
            verified.add(verifyApkBeforeInstall(apk, spec, sha256Sums, instVc, pin, false));
        }
        for (AppReleaseSpec spec : ordered) {
            Path apk = downloadedApksByPackage.get(spec.packageName);
            dispatcher.dispatchUserConsentedInstall(spec, apk, PKG_CHAOS_CONTROL.equals(spec.packageName));
        }
        return Collections.unmodifiableList(verified);
    }

    private static String sha256FromRaf(RandomAccessFile raf, long fileSize) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            raf.seek(0L);
            byte[] buf = new byte[65_536];
            long remaining = fileSize;
            while (remaining > 0L) {
                int toRead = (int) Math.min(buf.length, remaining);
                int n = raf.read(buf, 0, toRead);
                if (n <= 0) {
                    throw new VerificationException("APK_UNREADABLE", "Unexpected EOF hashing APK");
                }
                md.update(buf, 0, n);
                remaining -= n;
            }
            return toLowerHex(md.digest());
        } catch (VerificationException ve) {
            throw ve;
        } catch (Exception e) {
            throw new VerificationException("SHA256_ERROR", "Unable to hash APK: " + e.getClass().getSimpleName());
        }
    }

    private static int verifyApkV2V3CryptoFromRaf(RandomAccessFile raf, long fileSize, String expectedPin) throws IOException {
        int tailLen = (int) Math.min(fileSize, 65_535L + 22L);
        long tailStart = fileSize - tailLen;
        byte[] tail = new byte[tailLen];
        raf.seek(tailStart);
        raf.readFully(tail);

        int eocdRel = findEocdOffsetInTail(tail);
        if (eocdRel < 0) {
            throw new VerificationException("INVALID_APK_ZIP", "Missing ZIP EOCD");
        }
        long eocdOffset = tailStart + eocdRel;
        if (eocdOffset >= 20L) {
            byte[] zip64Sig = new byte[4];
            raf.seek(eocdOffset - 20L);
            raf.readFully(zip64Sig);
            if (zip64Sig[0] == 0x50 && zip64Sig[1] == 0x4B && zip64Sig[2] == 0x06 && zip64Sig[3] == 0x07) {
                throw new VerificationException("INVALID_APK_ZIP", "ZIP64 APK is not supported");
            }
        }
        long cdSize = Integer.toUnsignedLong(readInt32LE(tail, eocdRel + 12));
        long cdOffset = Integer.toUnsignedLong(readInt32LE(tail, eocdRel + 16));
        if (cdOffset < 32L || cdOffset > eocdOffset || cdOffset + cdSize != eocdOffset) {
            throw new VerificationException("UNSIGNED_APK", "APK has invalid Central Directory bounds");
        }

        byte[] footer = new byte[24];
        raf.seek(cdOffset - 24L);
        raf.readFully(footer);
        for (int i = 0; i < APK_SIG_BLOCK_MAGIC.length; i++) {
            if (footer[8 + i] != APK_SIG_BLOCK_MAGIC[i]) {
                throw new VerificationException("UNSIGNED_APK", "APK Signing Block magic missing");
            }
        }
        long blockSizeFooter = readInt64LE(footer, 0);
        if (blockSizeFooter < 24L
                || blockSizeFooter > MAX_SIGNING_BLOCK_BYTES
                || blockSizeFooter > cdOffset - 8L) {
            throw new VerificationException("INVALID_SIGNING_BLOCK", "APK Signing Block size out of bounds");
        }
        long blockStart = cdOffset - (blockSizeFooter + 8L);
        int blockTotalInt = (int) (blockSizeFooter + 8L);
        byte[] blockBytes = new byte[blockTotalInt];
        raf.seek(blockStart);
        raf.readFully(blockBytes);
        long blockSizeHeader = readInt64LE(blockBytes, 0);
        if (blockSizeHeader != blockSizeFooter) {
            throw new VerificationException("INVALID_SIGNING_BLOCK", "APK Signing Block header/footer mismatch");
        }

        int pairsEnd = blockTotalInt - 24;
        int pos = 8;
        Map<Integer, int[]> schemeRanges = new LinkedHashMap<>();
        while (pos < pairsEnd) {
            if (pos > pairsEnd - 12) {
                throw new VerificationException("INVALID_SIGNING_BLOCK", "Truncated signing block pair");
            }
            long pairLenLong = readInt64LE(blockBytes, pos);
            pos += 8;
            if (pairLenLong < 4L || pairLenLong > (long) (pairsEnd - pos)) {
                throw new VerificationException("INVALID_SIGNING_BLOCK", "Invalid signing block pair length");
            }
            int pairLen = (int) pairLenLong;
            int pairId = readInt32LE(blockBytes, pos);
            int valStart = pos + 4;
            int valEnd = pos + pairLen;
            pos = valEnd;
            if (pairId == APK_SIG_SCHEME_V31_ID || pairId == APK_SIG_SCHEME_V3_ID || pairId == APK_SIG_SCHEME_V2_ID) {
                if (schemeRanges.containsKey(pairId)) {
                    throw new VerificationException("INVALID_SIGNING_BLOCK", "Duplicate signature scheme block");
                }
                schemeRanges.put(pairId, new int[]{valStart, valEnd});
            }
        }

        int[] chosenIds = new int[]{APK_SIG_SCHEME_V31_ID, APK_SIG_SCHEME_V3_ID, APK_SIG_SCHEME_V2_ID};
        for (int chosen : chosenIds) {
            int[] range = schemeRanges.get(chosen);
            if (range != null) {
                return verifyChosenSchemeBlock(
                        raf, fileSize, blockStart, cdOffset, eocdOffset, chosen, blockBytes, range[0], range[1], expectedPin);
            }
        }
        throw new VerificationException("UNSIGNED_APK", "No v2/v3 APK Signature Scheme block present");
    }

    private static int verifyChosenSchemeBlock(
            RandomAccessFile raf,
            long fileSize,
            long blockStart,
            long cdOffset,
            long eocdOffset,
            int schemeId,
            byte[] blockBytes,
            int valStart,
            int valEnd,
            String expectedPin) throws IOException {
        boolean isV3Scheme = (schemeId == APK_SIG_SCHEME_V3_ID || schemeId == APK_SIG_SCHEME_V31_ID);
        int[] signersRange = readLengthPrefixedRange(blockBytes, valStart, valEnd);
        if (signersRange[1] != valEnd || signersRange[0] == signersRange[1]) {
            throw new VerificationException("INVALID_SIGNING_BLOCK", "Empty or malformed signers sequence");
        }
        CertificateFactory cf;
        try {
            cf = CertificateFactory.getInstance("X.509");
        } catch (Exception e) {
            throw new VerificationException("CERT_FACTORY_ERROR", "X.509 CertificateFactory unavailable");
        }

        int signerCount = 0;
        int matchedBits = 0;
        Map<String, byte[]> digestCache = new LinkedHashMap<>();
        int pos = signersRange[0];
        while (pos < signersRange[1]) {
            int[] signerRange = readLengthPrefixedRange(blockBytes, pos, signersRange[1]);
            pos = signerRange[1];
            signerCount++;

            int[] signedDataRange = readLengthPrefixedRange(blockBytes, signerRange[0], signerRange[1]);
            int afterSignedData = signedDataRange[1];
            long signerMinSdk = 0L;
            long signerMaxSdk = 0L;
            if (isV3Scheme) {
                if (afterSignedData > signerRange[1] - 8) {
                    throw new VerificationException("INVALID_SIGNING_BLOCK", "Truncated v3 signer minSDK/maxSDK");
                }
                signerMinSdk = Integer.toUnsignedLong(readInt32LE(blockBytes, afterSignedData));
                signerMaxSdk = Integer.toUnsignedLong(readInt32LE(blockBytes, afterSignedData + 4));
                afterSignedData += 8;
            }
            int[] sigsRange = readLengthPrefixedRange(blockBytes, afterSignedData, signerRange[1]);
            int[] pubKeyRange = readLengthPrefixedRange(blockBytes, sigsRange[1], signerRange[1]);
            if (pubKeyRange[1] != signerRange[1]) {
                throw new VerificationException("INVALID_SIGNING_BLOCK", "Trailing bytes in APK signer record");
            }

            int[] digestsRange = readLengthPrefixedRange(blockBytes, signedDataRange[0], signedDataRange[1]);
            int[] certsRange = readLengthPrefixedRange(blockBytes, digestsRange[1], signedDataRange[1]);
            int afterCerts = certsRange[1];
            if (isV3Scheme) {
                if (afterCerts > signedDataRange[1] - 8) {
                    throw new VerificationException("INVALID_SIGNING_BLOCK", "Truncated v3 signed_data minSDK/maxSDK");
                }
                long sdMinSdk = Integer.toUnsignedLong(readInt32LE(blockBytes, afterCerts));
                long sdMaxSdk = Integer.toUnsignedLong(readInt32LE(blockBytes, afterCerts + 4));
                afterCerts += 8;
                if (signerMinSdk != sdMinSdk || signerMaxSdk != sdMaxSdk || signerMinSdk > signerMaxSdk) {
                    throw new VerificationException("INVALID_SIGNING_BLOCK", "v3 signer/signed_data SDK range mismatch");
                }
            }
            if (afterCerts < signedDataRange[1]) {
                int[] addAttrsRange = readLengthPrefixedRange(blockBytes, afterCerts, signedDataRange[1]);
                afterCerts = addAttrsRange[1];
            }
            if (afterCerts != signedDataRange[1]) {
                throw new VerificationException("INVALID_SIGNING_BLOCK", "Trailing bytes in APK signed_data");
            }
            if (certsRange[0] == certsRange[1]) {
                throw new VerificationException("UNSIGNED_APK", "Signer contains zero certificates");
            }
            int[] leafCertRange = readLengthPrefixedRange(blockBytes, certsRange[0], certsRange[1]);
            byte[] leafCertBytes = Arrays.copyOfRange(blockBytes, leafCertRange[0], leafCertRange[1]);

            if (leafCertBytes.length < 32 || leafCertBytes[0] != 0x30) {
                throw new VerificationException("INVALID_CERT_DER", "Leaf certificate is not ASN.1 DER SEQUENCE");
            }
            X509Certificate leafCert;
            try {
                ByteArrayInputStream bais = new ByteArrayInputStream(leafCertBytes);
                leafCert = (X509Certificate) cf.generateCertificate(bais);
                if (leafCert == null || bais.available() != 0) {
                    throw new VerificationException("INVALID_CERT_DER", "Trailing bytes after leaf X.509 certificate");
                }
            } catch (VerificationException ve) {
                throw ve;
            } catch (Exception e) {
                throw new VerificationException("INVALID_CERT_DER", "Failed to parse leaf X.509 certificate");
            }

            PublicKey pub = leafCert.getPublicKey();
            if (!(pub instanceof RSAPublicKey)) {
                throw new VerificationException("RSA_4096_REQUIRED", "Signer public key is not RSA");
            }
            int bits = ((RSAPublicKey) pub).getModulus().bitLength();
            if (bits < MIN_RSA_KEY_BITS) {
                throw new VerificationException("RSA_4096_REQUIRED", "Signer RSA key too weak (" + bits + " bits < 4096)");
            }

            byte[] expectedPubEncoded = pub.getEncoded();
            byte[] declaredPubEncoded = Arrays.copyOfRange(blockBytes, pubKeyRange[0], pubKeyRange[1]);
            if (!MessageDigest.isEqual(expectedPubEncoded, declaredPubEncoded)) {
                throw new VerificationException("SIGNATURE_INVALID", "Signer public_key mismatches leaf X.509 cert");
            }

            String certFp;
            try {
                certFp = toLowerHex(MessageDigest.getInstance("SHA-256").digest(leafCertBytes));
            } catch (Exception e) {
                throw new VerificationException("CERT_HASH_ERROR", "Unable to hash signer certificate");
            }
            if (!constantTimeHexEquals(certFp, expectedPin)) {
                throw new VerificationException("SIGNER_CERT_MISMATCH", "Signer cert does not match pinned RSA-4096 fingerprint");
            }

            Map<Integer, byte[]> signedDigests = new LinkedHashMap<>();
            int dPos = digestsRange[0];
            while (dPos < digestsRange[1]) {
                int[] dEntry = readLengthPrefixedRange(blockBytes, dPos, digestsRange[1]);
                dPos = dEntry[1];
                if (dEntry[1] - dEntry[0] < 8) {
                    throw new VerificationException("INVALID_SIGNING_BLOCK", "Malformed digest entry");
                }
                int algId = readInt32LE(blockBytes, dEntry[0]);
                int[] digBytesRange = readLengthPrefixedRange(blockBytes, dEntry[0] + 4, dEntry[1]);
                signedDigests.put(algId, Arrays.copyOfRange(blockBytes, digBytesRange[0], digBytesRange[1]));
            }

            boolean verifiedSig = false;
            int sPos = sigsRange[0];
            while (sPos < sigsRange[1]) {
                int[] sEntry = readLengthPrefixedRange(blockBytes, sPos, sigsRange[1]);
                sPos = sEntry[1];
                if (sEntry[1] - sEntry[0] < 8) {
                    throw new VerificationException("INVALID_SIGNING_BLOCK", "Malformed signature entry");
                }
                int algId = readInt32LE(blockBytes, sEntry[0]);
                int[] sigBytesRange = readLengthPrefixedRange(blockBytes, sEntry[0] + 4, sEntry[1]);
                String jcaSigAlg;
                String hashAlg;
                if (algId == SIG_ALG_RSA_PKCS1_V15_SHA256) {
                    jcaSigAlg = "SHA256withRSA";
                    hashAlg = "SHA-256";
                } else if (algId == SIG_ALG_RSA_PKCS1_V15_SHA512) {
                    jcaSigAlg = "SHA512withRSA";
                    hashAlg = "SHA-512";
                } else {
                    continue;
                }

                boolean sigOk;
                try {
                    Signature sig = Signature.getInstance(jcaSigAlg);
                    sig.initVerify(pub);
                    sig.update(blockBytes, signedDataRange[0], signedDataRange[1] - signedDataRange[0]);
                    sigOk = sig.verify(blockBytes, sigBytesRange[0], sigBytesRange[1] - sigBytesRange[0]);
                } catch (Exception e) {
                    throw new VerificationException("SIGNATURE_INVALID", "Signature verification error: " + e.getClass().getSimpleName());
                }
                if (!sigOk) {
                    throw new VerificationException("SIGNATURE_INVALID", "APK v2/v3 RSA signature verification failed");
                }

                byte[] expectedContentDigest = signedDigests.get(algId);
                if (expectedContentDigest == null) {
                    throw new VerificationException("SIGNATURE_INVALID", "Missing signed content digest for algorithm");
                }
                byte[] actualContentDigest = digestCache.get(hashAlg);
                if (actualContentDigest == null) {
                    actualContentDigest = computeApkChunkedDigestFromRaf(
                            raf, fileSize, blockStart, cdOffset, eocdOffset, hashAlg);
                    digestCache.put(hashAlg, actualContentDigest);
                }
                if (!MessageDigest.isEqual(actualContentDigest, expectedContentDigest)) {
                    throw new VerificationException("SIGNATURE_INVALID", "APK v2/v3 Merkle content digest mismatch");
                }
                verifiedSig = true;
            }
            if (!verifiedSig) {
                throw new VerificationException("SIGNATURE_INVALID", "No supported verified RSA-4096 signature in APK");
            }
            matchedBits = bits;
        }
        if (signerCount != 1) {
            throw new VerificationException("MULTI_SIGNER_FORBIDDEN", "Expected exactly 1 pinned signer, found " + signerCount);
        }
        return matchedBits;
    }

    private static byte[] computeApkChunkedDigestFromRaf(
            RandomAccessFile raf,
            long fileSize,
            long blockStart,
            long cdOffset,
            long eocdOffset,
            String hashAlg) throws IOException {
        try {
            List<byte[]> chunkDigests = new ArrayList<>();
            hashSectionRange(raf, 0L, blockStart, hashAlg, chunkDigests);
            hashSectionRange(raf, cdOffset, eocdOffset, hashAlg, chunkDigests);

            long eocdLenLong = fileSize - eocdOffset;
            if (eocdLenLong <= 0L || eocdLenLong > 100_000L) {
                throw new VerificationException("INVALID_APK_ZIP", "EOCD length out of bounds");
            }
            byte[] eocd = new byte[(int) eocdLenLong];
            raf.seek(eocdOffset);
            raf.readFully(eocd);
            ByteBuffer.wrap(eocd, 16, 4).order(ByteOrder.LITTLE_ENDIAN).putInt((int) blockStart);
            MessageDigest eocdMd = MessageDigest.getInstance(hashAlg);
            eocdMd.update((byte) 0xA5);
            eocdMd.update(int32LE(eocd.length));
            eocdMd.update(eocd);
            chunkDigests.add(eocdMd.digest());

            MessageDigest top = MessageDigest.getInstance(hashAlg);
            top.update((byte) 0x5A);
            top.update(int32LE(chunkDigests.size()));
            for (byte[] d : chunkDigests) {
                top.update(d);
            }
            return top.digest();
        } catch (VerificationException ve) {
            throw ve;
        } catch (Exception e) {
            throw new VerificationException("SHA256_ERROR", "Merkle digest computation failed");
        }
    }

    private static void hashSectionRange(
            RandomAccessFile raf,
            long start,
            long end,
            String hashAlg,
            List<byte[]> outDigests) throws Exception {
        byte[] ioBuf = new byte[65_536];
        long pos = start;
        while (pos < end) {
            int chunkLen = (int) Math.min((long) CHUNK_SIZE_BYTES, end - pos);
            MessageDigest md = MessageDigest.getInstance(hashAlg);
            md.update((byte) 0xA5);
            md.update(int32LE(chunkLen));
            raf.seek(pos);
            int remaining = chunkLen;
            while (remaining > 0) {
                int n = raf.read(ioBuf, 0, Math.min(ioBuf.length, remaining));
                if (n <= 0) {
                    throw new VerificationException("APK_UNREADABLE", "Unexpected EOF hashing APK section");
                }
                md.update(ioBuf, 0, n);
                remaining -= n;
            }
            outDigests.add(md.digest());
            pos += chunkLen;
        }
    }

    private static byte[] int32LE(int v) {
        return ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array();
    }

    private static int[] readLengthPrefixedRange(byte[] raw, int pos, int limit) {
        if (pos > limit - 4) {
            throw new VerificationException("INVALID_SIGNING_BLOCK", "Truncated length-prefixed field");
        }
        long lenUnsigned = Integer.toUnsignedLong(readInt32LE(raw, pos));
        int start = pos + 4;
        if (lenUnsigned > (long) (limit - start)) {
            throw new VerificationException("INVALID_SIGNING_BLOCK", "Length-prefixed field exceeds bounds");
        }
        return new int[]{start, start + (int) lenUnsigned};
    }

    private static int findEocdOffsetInTail(byte[] data) {
        int minEocd = 22;
        if (data.length < minEocd) {
            return -1;
        }
        for (int i = data.length - minEocd; i >= 0; i--) {
            if (data[i] == 0x50 && data[i + 1] == 0x4B && data[i + 2] == 0x05 && data[i + 3] == 0x06) {
                int commentLen = (data[i + 20] & 0xFF) | ((data[i + 21] & 0xFF) << 8);
                if (i + 22 + commentLen == data.length) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static int readInt32LE(byte[] buf, int off) {
        return ByteBuffer.wrap(buf, off, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    private static long readInt64LE(byte[] buf, int off) {
        return ByteBuffer.wrap(buf, off, 8).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private static boolean constantTimeHexEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII),
                b.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII));
    }

    private static String toLowerHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static String optString(Map<String, Object> map, String key) {
        Object v = map.get(key);
        return v instanceof String ? ((String) v).trim() : "";
    }

    private static long requireStrictPositiveLong(Map<String, Object> map, String primaryKey, String fallbackKey) {
        Object v = map.containsKey(primaryKey) ? map.get(primaryKey) : map.get(fallbackKey);
        if (!(v instanceof Long)) {
            throw new VerificationException("INVALID_MANIFEST", "Expected integer for " + primaryKey);
        }
        long val = (Long) v;
        if (val <= 0L) {
            throw new VerificationException("INVALID_MANIFEST", primaryKey + " must be positive");
        }
        return val;
    }

    /** Minimal bounded JSON parser (zero org.json dependency) for pure-JDK manifest parsing. */
    private static final class MiniJsonParser {
        private static final int MAX_DEPTH = 16;
        private final String src;
        private int idx;

        MiniJsonParser(String src) {
            this.src = src;
        }

        Object parseRoot() {
            Object v = parseValue(0);
            skipWs();
            if (idx != src.length()) {
                throw new VerificationException("INVALID_MANIFEST", "Trailing garbage after JSON root");
            }
            return v;
        }

        private Object parseValue(int depth) {
            if (depth > MAX_DEPTH) {
                throw new VerificationException("INVALID_MANIFEST", "JSON nesting too deep");
            }
            skipWs();
            if (idx >= src.length()) {
                throw new VerificationException("INVALID_MANIFEST", "Unexpected EOF in JSON");
            }
            char c = src.charAt(idx);
            if (c == '{') return parseObject(depth + 1);
            if (c == '[') return parseArray(depth + 1);
            if (c == '"') return parseString();
            if (c == 't' && src.startsWith("true", idx)) {
                idx += 4;
                return Boolean.TRUE;
            }
            if (c == 'f' && src.startsWith("false", idx)) {
                idx += 5;
                return Boolean.FALSE;
            }
            if (c == 'n' && src.startsWith("null", idx)) {
                idx += 4;
                return null;
            }
            if (c == '-' || (c >= '0' && c <= '9')) {
                return parseNumber();
            }
            throw new VerificationException("INVALID_MANIFEST", "Unexpected JSON token at " + idx);
        }

        private Map<String, Object> parseObject(int depth) {
            idx++;
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (idx < src.length() && src.charAt(idx) == '}') {
                idx++;
                return map;
            }
            while (true) {
                skipWs();
                if (idx >= src.length() || src.charAt(idx) != '"') {
                    throw new VerificationException("INVALID_MANIFEST", "Expected JSON object key");
                }
                String key = parseString();
                if (map.containsKey(key)) {
                    throw new VerificationException("INVALID_MANIFEST", "Duplicate JSON key: " + key);
                }
                skipWs();
                if (idx >= src.length() || src.charAt(idx) != ':') {
                    throw new VerificationException("INVALID_MANIFEST", "Expected ':' after JSON key");
                }
                idx++;
                map.put(key, parseValue(depth));
                skipWs();
                if (idx >= src.length()) {
                    throw new VerificationException("INVALID_MANIFEST", "Unterminated JSON object");
                }
                char next = src.charAt(idx++);
                if (next == '}') {
                    return map;
                }
                if (next != ',') {
                    throw new VerificationException("INVALID_MANIFEST", "Expected ',' or '}' in JSON object");
                }
            }
        }

        private List<Object> parseArray(int depth) {
            idx++;
            List<Object> list = new ArrayList<>();
            skipWs();
            if (idx < src.length() && src.charAt(idx) == ']') {
                idx++;
                return list;
            }
            while (true) {
                list.add(parseValue(depth));
                skipWs();
                if (idx >= src.length()) {
                    throw new VerificationException("INVALID_MANIFEST", "Unterminated JSON array");
                }
                char next = src.charAt(idx++);
                if (next == ']') {
                    return list;
                }
                if (next != ',') {
                    throw new VerificationException("INVALID_MANIFEST", "Expected ',' or ']' in JSON array");
                }
            }
        }

        private String parseString() {
            idx++;
            StringBuilder sb = new StringBuilder();
            while (idx < src.length()) {
                char c = src.charAt(idx++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (idx >= src.length()) {
                        throw new VerificationException("INVALID_MANIFEST", "Unterminated escape");
                    }
                    char esc = src.charAt(idx++);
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
                            if (idx + 4 > src.length()) {
                                throw new VerificationException("INVALID_MANIFEST", "Truncated unicode escape");
                            }
                            sb.append((char) Integer.parseInt(src.substring(idx, idx + 4), 16));
                            idx += 4;
                            break;
                        default:
                            throw new VerificationException("INVALID_MANIFEST", "Invalid JSON escape");
                    }
                } else if (c < 0x20) {
                    throw new VerificationException("INVALID_MANIFEST", "Unescaped control char in JSON string");
                } else {
                    sb.append(c);
                }
            }
            throw new VerificationException("INVALID_MANIFEST", "Unterminated JSON string");
        }

        private Number parseNumber() {
            int start = idx;
            if (src.charAt(idx) == '-') idx++;
            while (idx < src.length() && src.charAt(idx) >= '0' && src.charAt(idx) <= '9') idx++;
            boolean isFloat = false;
            if (idx < src.length() && src.charAt(idx) == '.') {
                isFloat = true;
                idx++;
                while (idx < src.length() && src.charAt(idx) >= '0' && src.charAt(idx) <= '9') idx++;
            }
            if (idx < src.length() && (src.charAt(idx) == 'e' || src.charAt(idx) == 'E')) {
                isFloat = true;
                idx++;
                if (idx < src.length() && (src.charAt(idx) == '+' || src.charAt(idx) == '-')) idx++;
                while (idx < src.length() && src.charAt(idx) >= '0' && src.charAt(idx) <= '9') idx++;
            }
            String token = src.substring(start, idx);
            try {
                if (isFloat) {
                    return Double.valueOf(token);
                }
                return Long.valueOf(token);
            } catch (NumberFormatException nfe) {
                throw new VerificationException("INVALID_MANIFEST", "Invalid JSON number: " + token);
            }
        }

        private void skipWs() {
            while (idx < src.length()) {
                char c = src.charAt(idx);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    idx++;
                } else {
                    break;
                }
            }
        }
    }
}
