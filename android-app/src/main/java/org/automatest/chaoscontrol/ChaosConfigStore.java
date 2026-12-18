package org.automatest.chaoscontrol;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONObject;

import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

final class ChaosConfigStore {
    private static final String PREFS = "chaos_control_prefs";
    private static final ExecutorService IO_EXEC = Executors.newSingleThreadExecutor();
    private static volatile ChaosConfigStore instance;

    private final SharedPreferences prefs;
    private volatile String wsUrl;
    private volatile String secretHex;
    private volatile String e2eeKeyHex;
    private volatile String deviceNickname;
    private volatile String deviceSpkiSha256;
    private volatile boolean allowMainDisplay;
    private volatile boolean notificationsEnabled;
    private volatile String themeMode; // "dark" | "light"

    private ChaosConfigStore(Context appCtx) {
        this.prefs = appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        this.wsUrl = prefs.getString("ws_url", SealedPairingDefaults.DEFAULT_WS_URL);
        this.secretHex = prefs.getString("secret_hex", SealedPairingDefaults.DEFAULT_SECRET_HEX);
        this.e2eeKeyHex = prefs.getString("e2ee_key_hex", SealedPairingDefaults.DEFAULT_E2EE_KEY_HEX);
        String defaultNick = (SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME == null
                || SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME.isEmpty())
                ? SealedConfig.DEVICE_NICKNAME
                : SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME;
        this.deviceNickname = prefs.getString("device_nickname", defaultNick);
        this.deviceSpkiSha256 = prefs.getString("device_spki_sha256", SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256);
        this.allowMainDisplay = prefs.getBoolean("allow_main_display", false);
        this.notificationsEnabled = prefs.getBoolean("notifications_enabled", true);
        this.themeMode = prefs.getString("theme_mode", "dark");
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

    String wsUrl() { return wsUrl == null ? "" : wsUrl; }
    String secretHex() { return secretHex == null ? "" : secretHex; }
    String e2eeKeyHex() { return e2eeKeyHex == null ? "" : e2eeKeyHex; }

    String deviceNickname() {
        if (deviceNickname == null || deviceNickname.trim().isEmpty()) {
            return SealedConfig.DEVICE_NICKNAME;
        }
        return deviceNickname.trim().toLowerCase(Locale.ROOT);
    }

    String deviceSpkiSha256() { return deviceSpkiSha256 == null ? "" : deviceSpkiSha256; }
    boolean allowMainDisplay() { return allowMainDisplay; }
    boolean notificationsEnabled() { return notificationsEnabled; }
    String themeMode() { return themeMode; }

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
        updateConnection(newWsUrl, newSecretHex, this.e2eeKeyHex, allowMain);
    }

    void updateConnection(String newWsUrl, String newSecretHex, String newE2eeHex, boolean allowMain) {
        final String cleanUrl = newWsUrl == null ? "" : newWsUrl.trim();
        final String cleanSec = newSecretHex == null ? "" : newSecretHex.trim();
        final String cleanE2ee = newE2eeHex == null ? "" : newE2eeHex.trim();
        this.wsUrl = cleanUrl;
        this.secretHex = cleanSec;
        this.e2eeKeyHex = cleanE2ee;
        this.allowMainDisplay = allowMain;
        IO_EXEC.execute(() -> prefs.edit()
                .putString("ws_url", cleanUrl)
                .putString("secret_hex", cleanSec)
                .putString("e2ee_key_hex", cleanE2ee)
                .putBoolean("allow_main_display", allowMain)
                .apply());
    }

    void setDeviceNickname(String nickname) {
        final String cleanNick = nickname == null ? "" : nickname.trim().toLowerCase(Locale.ROOT);
        if (cleanNick.isEmpty()) return;
        this.deviceNickname = cleanNick;
        IO_EXEC.execute(() -> prefs.edit()
                .putString("device_nickname", cleanNick)
                .apply());
    }

    void updateV3DeviceIdentity(String nickname, String spkiSha256) {
        final String cleanNick = nickname == null ? "" : nickname.trim().toLowerCase(Locale.ROOT);
        final String cleanSpki = spkiSha256 == null ? "" : spkiSha256.trim().toLowerCase(Locale.ROOT);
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

    void setNotificationsEnabled(boolean enabled) {
        this.notificationsEnabled = enabled;
        IO_EXEC.execute(() -> prefs.edit().putBoolean("notifications_enabled", enabled).apply());
    }

    void setThemeMode(String mode) {
        final String m = "light".equalsIgnoreCase(mode) ? "light" : "dark";
        this.themeMode = m;
        IO_EXEC.execute(() -> prefs.edit().putString("theme_mode", m).apply());
    }

    boolean importVaultJson(String rawJson) {
        try {
            JSONObject obj = new JSONObject(rawJson);
            String url = obj.optString("relay_ws_url", "").trim();
            if (url.isEmpty()) {
                String httpUrl = obj.optString("relay_http_url", "").trim();
                if (httpUrl.startsWith("https://")) {
                    url = "wss://" + httpUrl.substring("https://".length()).replaceAll("/+$", "") + "/ws";
                }
            }
            String sec = obj.optString("relay_secret_hex", "").trim();
            if (url.isEmpty() || sec.length() < 32) {
                return false;
            }
            String e2ee = obj.optString("e2ee_master_key_hex", this.e2eeKeyHex).trim();
            boolean allowMain = obj.optBoolean("allow_main_display_default", false);
            updateConnection(url, sec, e2ee, allowMain);
            String nick = obj.optString("device_nickname", "").trim();
            String devSpki = obj.optString("device_spki_sha256", "").trim();
            if (!nick.isEmpty() || !devSpki.isEmpty()) {
                updateV3DeviceIdentity(nick, devSpki);
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
