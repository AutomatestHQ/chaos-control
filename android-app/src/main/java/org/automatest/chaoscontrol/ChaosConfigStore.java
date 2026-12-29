package org.automatest.chaoscontrol;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONObject;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

final class ChaosConfigStore {
    private static final String PREFS = "chaos_control_prefs";
    private static final Pattern STRICT_ANDROID_PACKAGE_RE =
            Pattern.compile("^[a-z][a-z0-9_]*(?:\\.[a-z][a-z0-9_]*)+$");
    static final String KEY_SEALED_OWNER_SPKI_B64 = "sealed_owner_spki_b64";
    static final String KEY_SEALED_DEFAULTS_SHA256 = "sealed_defaults_sha256";
    static final String KEY_BLOCKED_PACKAGES = "blocked_packages_csv";
    static final String KEY_REVOKED_SPKIS = "revoked_spkis";
    static final String KEY_MIN_STREAM_CERT_EPOCH = "min_stream_cert_epoch";
    static final String KEY_PAUSED = "owner_paused";
    static final String KEY_RELAY_ENABLED = "relay_enabled";
    static final String KEY_KEEP_SCREEN_AWAKE_DURING_SESSION = "keep_screen_awake_during_session";
    static final boolean DEFAULT_KEEP_SCREEN_AWAKE_DURING_SESSION = true;
    static final String KEY_WAKE_SCREEN_FOR_SESSION = "wake_screen_for_active_session_and_restore";
    static final boolean DEFAULT_WAKE_SCREEN_FOR_SESSION = true;
    static final int MIN_RELAY_SECRET_HEX_LENGTH = 32;
    static final String THEME_SYSTEM = "system";
    static final String THEME_LIGHT = "light";
    static final String THEME_DARK = "dark";
    private static final ExecutorService IO_EXEC = Executors.newSingleThreadExecutor();
    private static final Object WRITE_LOCK = new Object();
    private static volatile ChaosConfigStore instance;

    private final SharedPreferences prefs;
    private volatile String wsUrl;
    private volatile String secretHex;
    private volatile String e2eeKeyHex;
    private volatile String deviceNickname;
    private volatile String deviceSpkiSha256;
    private volatile String sealedOwnerSpkiB64;
    private volatile boolean allowMainDisplay;
    private volatile boolean keepScreenAwakeDuringSession;
    private volatile boolean wakeScreenForSession;
    private volatile boolean notificationsEnabled;
    private volatile String themeMode; // "system" | "dark" | "light"
    private volatile Set<String> blockedPackages;
    private volatile Set<String> revokedSpkis;
    private volatile int minStreamCertEpoch;
    private volatile boolean paused;
    private volatile boolean relayEnabled;

    private ChaosConfigStore(Context appCtx) {
        this(appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE));
    }

    ChaosConfigStore(SharedPreferences prefs) {
        this.prefs = prefs;

        String rawWs = prefs.getString("ws_url", SealedPairingDefaults.DEFAULT_RELAY_WS_URL);
        String resolvedWs = isNonEmpty(rawWs) ? rawWs.trim() : safeTrim(SealedPairingDefaults.DEFAULT_RELAY_WS_URL);
        String resolvedSecret = prefs.getString("secret_hex", SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX);
        String resolvedE2ee = prefs.getString("e2ee_key_hex", SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX);
        String resolvedDevSpki = prefs.getString("device_spki_sha256", SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256);
        String resolvedOwnerSpki = prefs.getString(KEY_SEALED_OWNER_SPKI_B64, "");

        if (SealedConfig.SEALED_MODE
                && SealedConfig.OWNER_ECDSA_SPKI_B64 != null
                && !SealedConfig.OWNER_ECDSA_SPKI_B64.isEmpty()
                && !SealedConfig.OWNER_ECDSA_SPKI_B64.contains("REPLACE_WITH_")) {
            String compiledDefaultsSha = computeCompiledDefaultsSha256();
            String storedDefaultsSha = prefs.getString(KEY_SEALED_DEFAULTS_SHA256, "");
            boolean ownerChanged = !SealedConfig.OWNER_ECDSA_SPKI_B64.equals(resolvedOwnerSpki);
            boolean defaultsChanged = !compiledDefaultsSha.isEmpty()
                    && !compiledDefaultsSha.equals(storedDefaultsSha);

            if (ownerChanged || defaultsChanged) {
                SharedPreferences.Editor editor = prefs.edit();
                if (isNonEmpty(SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX)) {
                    resolvedE2ee = SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX.trim();
                    editor.putString("e2ee_key_hex", resolvedE2ee);
                }
                if (isNonEmpty(SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256)) {
                    resolvedDevSpki = SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256
                            .trim()
                            .toLowerCase(Locale.ROOT);
                    editor.putString("device_spki_sha256", resolvedDevSpki);
                }
                String existingWsPref = prefs.getString("ws_url", "");
                if (isNonEmpty(SealedPairingDefaults.DEFAULT_RELAY_WS_URL) && !isNonEmpty(existingWsPref)) {
                    resolvedWs = SealedPairingDefaults.DEFAULT_RELAY_WS_URL.trim();
                    editor.putString("ws_url", resolvedWs);
                }
                if (isNonEmpty(SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX)) {
                    resolvedSecret = SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX.trim();
                    editor.putString("secret_hex", resolvedSecret);
                }
                resolvedOwnerSpki = SealedConfig.OWNER_ECDSA_SPKI_B64;
                editor.putString(KEY_SEALED_OWNER_SPKI_B64, resolvedOwnerSpki);
                if (!compiledDefaultsSha.isEmpty()) {
                    editor.putString(KEY_SEALED_DEFAULTS_SHA256, compiledDefaultsSha);
                }
                final SharedPreferences.Editor migrationEditor = editor;
                synchronized (WRITE_LOCK) {
                    migrationEditor.apply();
                }
            }
        }

        this.wsUrl = resolvedWs;
        this.secretHex = safeTrim(resolvedSecret);
        this.e2eeKeyHex = safeTrim(resolvedE2ee);
        String defaultNick = isNonEmpty(SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME)
                ? SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME.trim()
                : SealedConfig.DEVICE_NICKNAME;
        this.deviceNickname = prefs.getString("device_nickname", defaultNick);
        this.deviceSpkiSha256 = safeTrim(resolvedDevSpki);
        this.sealedOwnerSpkiB64 = safeTrim(resolvedOwnerSpki);
        this.allowMainDisplay = prefs.getBoolean("allow_main_display", false);
        this.keepScreenAwakeDuringSession = prefs.getBoolean(
                KEY_KEEP_SCREEN_AWAKE_DURING_SESSION, DEFAULT_KEEP_SCREEN_AWAKE_DURING_SESSION);
        this.wakeScreenForSession = prefs.getBoolean(
                KEY_WAKE_SCREEN_FOR_SESSION, DEFAULT_WAKE_SCREEN_FOR_SESSION);
        this.notificationsEnabled = prefs.getBoolean("notifications_enabled", true);
        this.themeMode = normalizeThemeMode(prefs.getString("theme_mode", THEME_SYSTEM));
        this.blockedPackages = parseBlockedPackages(prefs.getString(KEY_BLOCKED_PACKAGES, ""));
        this.revokedSpkis = parseRevokedSpkis(prefs.getString(KEY_REVOKED_SPKIS, ""));
        this.minStreamCertEpoch = parseMinStreamCertEpoch(prefs.getString(KEY_MIN_STREAM_CERT_EPOCH, "1"));
        this.paused = prefs.getBoolean(KEY_PAUSED, false);
        this.relayEnabled = prefs.getBoolean(KEY_RELAY_ENABLED, false);
    }

    private static boolean isNonEmpty(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }

    private static String computeCompiledDefaultsSha256() {
        String e2ee = safeTrim(SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX);
        String devSpki = safeTrim(SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256).toLowerCase(Locale.ROOT);
        String ws = safeTrim(SealedPairingDefaults.DEFAULT_RELAY_WS_URL);
        String sec = safeTrim(SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX);
        if (e2ee.isEmpty() && devSpki.isEmpty() && ws.isEmpty() && sec.isEmpty()) {
            return "";
        }
        try {
            // FROZEN MIGRATION INVARIANT: Do NOT rename the "v3.1.1" hash domain prefix below.
            // Existing upgraded devices compare this SHA-256 against stored sealed_defaults_sha256
            // in SharedPreferences to detect newly compiled pairing defaults across in-place upgrades.
            String material = "ChaosControl-SealedDefaults-v3.1.1|"
                    + safeTrim(SealedConfig.OWNER_ECDSA_SPKI_B64) + "|"
                    + e2ee + "|"
                    + devSpki + "|"
                    + ws + "|"
                    + sec;
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(material.getBytes(StandardCharsets.UTF_8));
            return SealedConfig.toLowerHex(digest);
        } catch (Exception e) {
            return "";
        }
    }

    static ChaosConfigStore get(Context ctx) {
        if (instance == null) {
            synchronized (ChaosConfigStore.class) {
                if (instance == null) {
                    instance = new ChaosConfigStore(ctx.getApplicationContext());
                }
            }
        }
        return instance;
    }

    static void resetInstanceForTest() {
        synchronized (ChaosConfigStore.class) {
            instance = null;
        }
    }

    String wsUrl() { return wsUrl == null ? "" : wsUrl; }
    String secretHex() { return secretHex == null ? "" : secretHex; }
    String e2eeKeyHex() { return e2eeKeyHex == null ? "" : e2eeKeyHex; }
    String sealedOwnerSpkiB64() { return sealedOwnerSpkiB64 == null ? "" : sealedOwnerSpkiB64; }

    String deviceNickname() {
        if (deviceNickname == null || deviceNickname.trim().isEmpty()) {
            return SealedConfig.DEVICE_NICKNAME;
        }
        return deviceNickname.trim().toLowerCase(Locale.ROOT);
    }

    String deviceSpkiSha256() { return deviceSpkiSha256 == null ? "" : deviceSpkiSha256; }
    boolean allowMainDisplay() { return allowMainDisplay; }
    boolean keepScreenAwakeDuringSession() { return keepScreenAwakeDuringSession; }
    boolean wakeScreenForSession() { return wakeScreenForSession; }
    boolean notificationsEnabled() { return notificationsEnabled; }
    static String normalizeThemeMode(String mode) {
        if (mode == null) {
            return THEME_SYSTEM;
        }
        String clean = mode.trim().toLowerCase(Locale.ROOT);
        if (THEME_LIGHT.equals(clean)) {
            return THEME_LIGHT;
        }
        if (THEME_DARK.equals(clean)) {
            return THEME_DARK;
        }
        return THEME_SYSTEM;
    }

    String themeMode() { return normalizeThemeMode(themeMode); }
    Set<String> blockedPackages() { return blockedPackages; }
    Set<String> revokedSpkis() { return revokedSpkis; }
    int minStreamCertEpoch() { return minStreamCertEpoch; }
    boolean isPaused() { return paused; }
    boolean relayEnabled() { return relayEnabled; }

    void setBlockedPackages(Collection<String> packages) {
        Set<String> normalized = normalizeBlockedPackages(packages);
        final String serialized = String.join(",", normalized);
        synchronized (WRITE_LOCK) {
            this.blockedPackages = normalized;
            IO_EXEC.execute(() -> prefs.edit().putString(KEY_BLOCKED_PACKAGES, serialized).apply());
        }
    }

    void setPaused(boolean isPaused) {
        synchronized (WRITE_LOCK) {
            this.paused = isPaused;
            IO_EXEC.execute(() -> prefs.edit().putBoolean(KEY_PAUSED, isPaused).apply());
        }
    }

    void setKeepScreenAwakeDuringSession(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.keepScreenAwakeDuringSession = enabled;
            // Enqueue directly in SharedPreferences so setting persists reliably across restarts.
            prefs.edit().putBoolean(KEY_KEEP_SCREEN_AWAKE_DURING_SESSION, enabled).apply();
        }
    }

    void setWakeScreenForSession(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.wakeScreenForSession = enabled;
            prefs.edit().putBoolean(KEY_WAKE_SCREEN_FOR_SESSION, enabled).apply();
        }
    }

    void setRelayEnabled(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.relayEnabled = enabled;
            // Enqueue directly in Android QueuedWork so stopSelf()/process kill flushes it.
            prefs.edit().putBoolean(KEY_RELAY_ENABLED, enabled).apply();
        }
    }

    private static Set<String> parseRevokedSpkis(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return Collections.emptySet();
        }
        String[] parts = raw.split("[,\\r\\n]+");
        TreeSet<String> out = new TreeSet<>();
        for (String p : parts) {
            if (p == null) {
                continue;
            }
            String clean = p.trim().toLowerCase(Locale.ROOT);
            if (isLowerHex64(clean)) {
                out.add(clean);
            }
        }
        return out.isEmpty() ? Collections.emptySet() : Collections.unmodifiableSet(new LinkedHashSet<>(out));
    }

    private static boolean isLowerHex64(String s) {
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

    private static int parseMinStreamCertEpoch(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return 1;
        }
        try {
            return Math.max(1, Integer.parseInt(raw.trim()));
        } catch (NumberFormatException ignored) {
            return 1;
        }
    }

    private static Set<String> parseBlockedPackages(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return Collections.emptySet();
        }
        String[] parts = raw.split("[,\\r\\n]+");
        List<String> list = new ArrayList<>(parts.length);
        for (String p : parts) {
            if (p != null && !p.trim().isEmpty()) {
                list.add(p.trim());
            }
        }
        return normalizeBlockedPackages(list);
    }

    private static boolean isHiddenControlCodePoint(int cp) {
        return cp == 0x034F
                || cp == 0x180E
                || Character.isISOControl(cp)
                || Character.getType(cp) == Character.FORMAT;
    }

    private static String normalizeBlockedPackageOrNull(String pkg) {
        if (pkg == null) {
            return null;
        }
        StringBuilder sb = new StringBuilder(pkg.length());
        for (int i = 0; i < pkg.length(); i++) {
            int cp = pkg.codePointAt(i);
            if (isHiddenControlCodePoint(cp)) {
                if (Character.isSupplementaryCodePoint(cp)) {
                    i++;
                }
                continue;
            }
            sb.appendCodePoint(cp);
            if (Character.isSupplementaryCodePoint(cp)) {
                i++;
            }
        }
        String clean = sb.toString().trim().toLowerCase(Locale.ROOT);
        int slash = clean.indexOf('/');
        if (slash >= 0) {
            clean = clean.substring(0, slash);
        }
        if (clean.isEmpty() || !STRICT_ANDROID_PACKAGE_RE.matcher(clean).matches()) {
            return null;
        }
        return clean;
    }

    static boolean isValidBlockedPackage(String pkg) {
        return normalizeBlockedPackageOrNull(pkg) != null;
    }

    static Set<String> normalizeBlockedPackages(Collection<String> packages) {
        if (packages == null || packages.isEmpty()) {
            return Collections.emptySet();
        }
        TreeSet<String> out = new TreeSet<>();
        for (String pkg : packages) {
            String clean = normalizeBlockedPackageOrNull(pkg);
            if (clean != null) {
                out.add(clean);
            }
        }
        return Collections.unmodifiableSet(new LinkedHashSet<>(out));
    }

    byte[] e2eeKeyBytesOrNull() {
        String hex = e2eeKeyHex == null ? "" : e2eeKeyHex.trim().toLowerCase(Locale.ROOT);
        if (hex.length() != 64) {
            return null;
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    void updateConnection(String newWsUrl, String newSecretHex, boolean allowMain) {
        final String cleanUrl = newWsUrl == null ? "" : newWsUrl.trim();
        final String cleanSec = newSecretHex == null ? "" : newSecretHex.trim();
        synchronized (WRITE_LOCK) {
            final String cleanE2ee = safeTrim(this.e2eeKeyHex);
            this.wsUrl = cleanUrl;
            this.secretHex = cleanSec;
            this.e2eeKeyHex = cleanE2ee;
            this.allowMainDisplay = allowMain;
            prefs.edit()
                    .putString("ws_url", cleanUrl)
                    .putString("secret_hex", cleanSec)
                    .putString("e2ee_key_hex", cleanE2ee)
                    .putBoolean("allow_main_display", allowMain)
                    .apply();
        }
    }

    void updateConnection(String newWsUrl, String newSecretHex, String newE2eeHex, boolean allowMain) {
        final String cleanUrl = newWsUrl == null ? "" : newWsUrl.trim();
        final String cleanSec = newSecretHex == null ? "" : newSecretHex.trim();
        final String cleanE2ee = newE2eeHex == null ? "" : newE2eeHex.trim();
        synchronized (WRITE_LOCK) {
            this.wsUrl = cleanUrl;
            this.secretHex = cleanSec;
            this.e2eeKeyHex = cleanE2ee;
            this.allowMainDisplay = allowMain;
            prefs.edit()
                    .putString("ws_url", cleanUrl)
                    .putString("secret_hex", cleanSec)
                    .putString("e2ee_key_hex", cleanE2ee)
                    .putBoolean("allow_main_display", allowMain)
                    .apply();
        }
    }

    void setDeviceNickname(String nickname) {
        final String cleanNick = nickname == null ? "" : nickname.trim().toLowerCase(Locale.ROOT);
        if (cleanNick.isEmpty()) return;
        synchronized (WRITE_LOCK) {
            this.deviceNickname = cleanNick;
            IO_EXEC.execute(() -> prefs.edit()
                    .putString("device_nickname", cleanNick)
                    .apply());
        }
    }

    void updateV3DeviceIdentity(String nickname, String spkiSha256) {
        final String cleanNick = nickname == null ? "" : nickname.trim().toLowerCase(Locale.ROOT);
        final String cleanSpki = spkiSha256 == null ? "" : spkiSha256.trim().toLowerCase(Locale.ROOT);
        synchronized (WRITE_LOCK) {
            if (!cleanNick.isEmpty()) {
                this.deviceNickname = cleanNick;
            }
            this.deviceSpkiSha256 = cleanSpki;
            final String persistedNick = this.deviceNickname;
            IO_EXEC.execute(() -> prefs.edit()
                    .putString("device_nickname", persistedNick)
                    .putString("device_spki_sha256", cleanSpki)
                    .apply());
        }
    }

    void setNotificationsEnabled(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.notificationsEnabled = enabled;
            IO_EXEC.execute(() -> prefs.edit().putBoolean("notifications_enabled", enabled).apply());
        }
    }

    void setThemeMode(String mode) {
        final String m = normalizeThemeMode(mode);
        synchronized (WRITE_LOCK) {
            this.themeMode = m;
            IO_EXEC.execute(() -> prefs.edit().putString("theme_mode", m).apply());
        }
    }

    static boolean isValidRelayWsUrl(String wsUrl) {
        String url = wsUrl == null ? "" : wsUrl.trim();
        if (url.isEmpty()) {
            return false;
        }
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost();
            int port = uri.getPort();
            if (host == null || host.isEmpty() || uri.getRawUserInfo() != null
                    || uri.getRawFragment() != null
                    || (port != -1 && (port < 1 || port > 65535))) {
                return false;
            }
            if ("wss".equals(scheme)) {
                return true;
            }
            return "ws".equals(scheme)
                    && ("127.0.0.1".equals(host) || "localhost".equalsIgnoreCase(host));
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    static boolean isValidRelaySecretHex(String secretHex) {
        if (secretHex == null) {
            return false;
        }
        String sec = secretHex.trim();
        if (sec.length() < MIN_RELAY_SECRET_HEX_LENGTH) {
            return false;
        }
        for (int i = 0; i < sec.length(); i++) {
            char c = sec.charAt(i);
            boolean isHex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!isHex) {
                return false;
            }
        }
        return true;
    }

    boolean importVaultJson(String rawJson) {
        try {
            JSONObject obj = new JSONObject(rawJson);
            String url = obj.optString("relay_ws_url", "").trim();
            if (url.isEmpty()) {
                String httpUrl = obj.optString("relay_http_url", "").trim();
                String httpLower = httpUrl.toLowerCase(Locale.ROOT);
                if (httpLower.startsWith("https://") && httpUrl.indexOf('?') < 0 && httpUrl.indexOf('#') < 0) {
                    url = "wss://" + httpUrl.substring("https://".length()).replaceAll("/+$", "") + "/ws";
                }
            }
            String sec = obj.optString("relay_secret_hex", "").trim();
            if (!isValidRelayWsUrl(url) || !isValidRelaySecretHex(sec)) {
                return false;
            }
            final boolean keyPresent = obj.has("e2ee_master_key_hex");
            final String rawE2ee = keyPresent ? obj.optString("e2ee_master_key_hex", "") : "";
            final String trimmedE2ee = rawE2ee == null ? "" : rawE2ee.trim();
            final boolean hasE2ee = keyPresent && !trimmedE2ee.isEmpty() && !"null".equalsIgnoreCase(trimmedE2ee);
            final String jsonE2ee = hasE2ee ? trimmedE2ee : "";
            final boolean allowMain = obj.optBoolean("allow_main_display_default", false);
            final String cleanNick = obj.optString("device_nickname", "").trim().toLowerCase(Locale.ROOT);
            final String cleanSpki = obj.optString("device_spki_sha256", "").trim().toLowerCase(Locale.ROOT);
            final boolean hasIdentity = !cleanNick.isEmpty() || !cleanSpki.isEmpty();
            final String cleanUrl = url;
            final String cleanSec = sec;
            synchronized (WRITE_LOCK) {
                final String effE2ee = hasE2ee ? jsonE2ee : safeTrim(this.e2eeKeyHex);
                this.wsUrl = cleanUrl;
                this.secretHex = cleanSec;
                this.e2eeKeyHex = effE2ee;
                this.allowMainDisplay = allowMain;
                if (hasIdentity) {
                    if (!cleanNick.isEmpty()) {
                        this.deviceNickname = cleanNick;
                    }
                    this.deviceSpkiSha256 = cleanSpki;
                }
                final String persistedNick = this.deviceNickname;
                SharedPreferences.Editor ed = prefs.edit()
                        .putString("ws_url", cleanUrl)
                        .putString("secret_hex", cleanSec)
                        .putString("e2ee_key_hex", effE2ee)
                        .putBoolean("allow_main_display", allowMain);
                if (hasIdentity) {
                    ed.putString("device_nickname", persistedNick)
                            .putString("device_spki_sha256", cleanSpki);
                }
                ed.apply();
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
