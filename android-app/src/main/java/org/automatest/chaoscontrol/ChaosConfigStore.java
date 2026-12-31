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
import java.util.regex.Pattern;

final class ChaosConfigStore {
    private static final String PREFS = "chaos_control_prefs";
    private static final String CCB1_PREFIX = "CCB1.";
    private static final Pattern STRICT_ANDROID_PACKAGE_RE =
            Pattern.compile("^[a-z][a-z0-9_]*(?:\\.[a-z][a-z0-9_]*)+$");
    static final String KEY_SEALED_OWNER_SPKI_B64 = "sealed_owner_spki_b64";
    static final String KEY_SEALED_DEFAULTS_SHA256 = "sealed_defaults_sha256";
    static final String KEY_LAST_SEALED_WS_URL = "last_sealed_ws_url";
    static final String KEY_LAST_SEALED_TUNNEL_WS_URL = "last_sealed_tunnel_ws_url";
    static final String KEY_LAST_SEALED_LAN_WS_URL = "last_sealed_lan_ws_url";
    static final String KEY_LAST_SEALED_CCB1_BEACON = "last_sealed_ccb1_beacon";
    static final String KEY_LAST_SEALED_DEVICE_NICKNAME = "last_sealed_device_nickname";
    static final String KEY_LAST_SEALED_E2EE_SHA256 = "last_sealed_e2ee_sha256";
    static final String KEY_LAST_SEALED_DEVICE_SPKI = "last_sealed_device_spki_sha256";
    static final String KEY_LAST_SEALED_SECRET_SHA256 = "last_sealed_secret_sha256";
    private static final String QUICK_TUNNEL_HOST_SUFFIX = ".trycloudflare" + ".com";
    static final String KEY_BLOCKED_PACKAGES = "blocked_packages_csv";
    static final String KEY_REVOKED_SPKIS = "revoked_spkis";
    static final String KEY_MIN_STREAM_CERT_EPOCH = "min_stream_cert_epoch";
    static final String KEY_PAUSED = "owner_paused";
    static final String KEY_RELAY_ENABLED = "relay_enabled";
    static final String KEY_TUNNEL_WS_URL = "tunnel_ws_url";
    static final String KEY_LAN_WS_URL = "lan_ws_url";
    static final String KEY_CCB1_BEACON = "ccb1_beacon";
    static final String KEY_CCB1_AUTO_FETCH_ENABLED = "ccb1_auto_fetch_enabled";
    static final String KEY_CCB1_LAST_SEQ = "ccb1_last_seq";
    static final String KEY_CCB1_LAST_TS_MS = "ccb1_last_ts_ms";
    static final String KEY_LKG_KIND = "lkg_kind";
    static final String KEY_LKG_WS_URL = "lkg_ws_url";
    static final String KEY_LKG_SUCCEEDED_AT_MS = "lkg_succeeded_at_ms";
    static final String KEY_SUBSLOT_DEVICE_ID = "subslot_device_id";
    static final String KEY_LAST_TRANSPORT_BANNER = "last_transport_banner";
    static final String KEY_KEEP_SCREEN_AWAKE_DURING_SESSION = "keep_screen_awake_during_session";
    static final boolean DEFAULT_KEEP_SCREEN_AWAKE_DURING_SESSION = true;
    static final String KEY_WAKE_SCREEN_FOR_SESSION = "wake_screen_for_active_session_and_restore";
    static final boolean DEFAULT_WAKE_SCREEN_FOR_SESSION = true;
    static final String KEY_CACHED_PEERS_JSON = "cached_peers_json";
    static final String KEY_POST_UPDATE_RECOVERY_PENDING = "post_update_recovery_pending";
    static final String KEY_POST_UPDATE_RECOVERY_TS_MS = "post_update_recovery_ts_ms";
    static final int MAX_CACHED_PEERS_JSON_BYTES = 32 * 1024;
    static final int MIN_RELAY_SECRET_HEX_LENGTH = 32;
    static final String THEME_SYSTEM = "system";
    static final String THEME_LIGHT = "light";
    static final String THEME_DARK = "dark";
    private static final Object WRITE_LOCK = new Object();
    private static volatile ChaosConfigStore instance;

    private final SharedPreferences prefs;
    private volatile String wsUrl;
    private volatile String tunnelWsUrl;
    private volatile String lanWsUrl;
    private volatile String ccb1Beacon;
    private volatile boolean ccb1AutoFetchEnabled;
    private volatile long ccb1LastSeq;
    private volatile long ccb1LastTsMs;
    private volatile String lkgKind;
    private volatile String lkgWsUrl;
    private volatile long lkgSucceededAtMs;
    private volatile String subslotDeviceId;
    private volatile String lastTransportBanner;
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
    private volatile String cachedPeersJson;

    private ChaosConfigStore(Context appCtx) {
        this(appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE));
    }

    ChaosConfigStore(SharedPreferences prefs) {
        this.prefs = prefs;

        String rawWs = safeGetString(prefs, "ws_url", SealedPairingDefaults.DEFAULT_RELAY_WS_URL);
        String resolvedWs = isNonEmpty(rawWs) ? rawWs.trim() : safeTrim(SealedPairingDefaults.DEFAULT_RELAY_WS_URL);
        String resolvedSecret = safeGetString(prefs, "secret_hex", SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX);
        String resolvedE2ee = safeGetString(prefs, "e2ee_key_hex", SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX);
        String resolvedDevSpki = safeGetString(prefs, "device_spki_sha256", SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256);
        String resolvedOwnerSpki = safeGetString(prefs, KEY_SEALED_OWNER_SPKI_B64, "");
        String defaultTunnel = readOptionalDefaultString("DEFAULT_TUNNEL_WS_URL");
        String defaultLan = readOptionalDefaultString("DEFAULT_LAN_WS_URL");
        String defaultBeacon = readOptionalDefaultString("DEFAULT_CCB1_BEACON");
        boolean defaultAutoFetch = readOptionalDefaultBoolean("DEFAULT_CCB1_AUTO_FETCH_ENABLED", true);
        String defaultNick = isNonEmpty(SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME)
                ? SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME.trim().toLowerCase(Locale.ROOT)
                : safeTrim(SealedConfig.DEVICE_NICKNAME).toLowerCase(Locale.ROOT);
        String resolvedTunnel = safeGetString(prefs, KEY_TUNNEL_WS_URL, defaultTunnel);
        String resolvedLan = safeGetString(prefs, KEY_LAN_WS_URL, defaultLan);
        String resolvedBeacon = safeGetString(prefs, KEY_CCB1_BEACON, defaultBeacon);
        String resolvedNick = safeGetString(prefs, "device_nickname", defaultNick);

        if (prefs != null
                && SealedConfig.SEALED_MODE
                && SealedConfig.OWNER_ECDSA_SPKI_B64 != null
                && !SealedConfig.OWNER_ECDSA_SPKI_B64.isEmpty()
                && !SealedConfig.OWNER_ECDSA_SPKI_B64.contains("REPLACE_WITH_")) {
            String compiledDefaultsSha = computeCompiledDefaultsSha256();
            String storedDefaultsSha = safeGetString(prefs, KEY_SEALED_DEFAULTS_SHA256, "");
            boolean ownerChanged = !SealedConfig.OWNER_ECDSA_SPKI_B64.equals(resolvedOwnerSpki);
            boolean defaultsChanged = !compiledDefaultsSha.isEmpty()
                    && !compiledDefaultsSha.equals(storedDefaultsSha);

            if (ownerChanged || defaultsChanged) {
                SharedPreferences.Editor editor = prefs.edit();
                String existingDevSpki = safeTrim(safeGetString(prefs, "device_spki_sha256", "")).toLowerCase(Locale.ROOT);
                String existingE2ee = safeTrim(safeGetString(prefs, "e2ee_key_hex", "")).toLowerCase(Locale.ROOT);
                String existingSecret = safeTrim(safeGetString(prefs, "secret_hex", ""));
                String defaultDevSpki = safeTrim(SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256).toLowerCase(Locale.ROOT);
                String defaultE2ee = safeTrim(SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX).toLowerCase(Locale.ROOT);
                String defaultSecret = safeTrim(SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX);
                String defaultWs = safeTrim(SealedPairingDefaults.DEFAULT_RELAY_WS_URL);
                String defaultE2eeSha = sha256HexOrEmpty(defaultE2ee);
                String defaultSecretSha = sha256HexOrEmpty(defaultSecret);
                String lastSealedE2eeSha = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_E2EE_SHA256, "")).toLowerCase(Locale.ROOT);
                String lastSealedDevSpki = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_DEVICE_SPKI, "")).toLowerCase(Locale.ROOT);
                String lastSealedSecretSha = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_SECRET_SHA256, "")).toLowerCase(Locale.ROOT);

                boolean hasCompiledDefaults = !compiledDefaultsSha.isEmpty();
                boolean ownerExplicitlyChanged = !resolvedOwnerSpki.isEmpty()
                        && !SealedConfig.OWNER_ECDSA_SPKI_B64.equals(resolvedOwnerSpki);
                boolean compiledE2eeChanged = !defaultE2ee.isEmpty()
                        && (lastSealedE2eeSha.isEmpty()
                            ? !defaultE2ee.equals(existingE2ee)
                            : !defaultE2eeSha.equals(lastSealedE2eeSha));
                boolean compiledDevSpkiChanged = !defaultDevSpki.isEmpty()
                        && (lastSealedDevSpki.isEmpty()
                            ? !defaultDevSpki.equals(existingDevSpki)
                            : !defaultDevSpki.equals(lastSealedDevSpki));
                boolean compiledSecretChanged = !defaultSecret.isEmpty()
                        && (lastSealedSecretSha.isEmpty()
                            ? !defaultSecret.equals(existingSecret)
                            : !defaultSecretSha.equals(lastSealedSecretSha));
                boolean deviceIdentityChanged = ownerExplicitlyChanged
                        || (hasCompiledDefaults && (compiledDevSpkiChanged || compiledE2eeChanged));
                boolean beaconKeyChanged = ownerExplicitlyChanged
                        || (hasCompiledDefaults && compiledE2eeChanged);
                boolean hasAnyTransportDefault = !defaultWs.isEmpty()
                        || !defaultTunnel.isEmpty()
                        || !defaultLan.isEmpty()
                        || !defaultBeacon.isEmpty();

                if (ownerExplicitlyChanged || deviceIdentityChanged) {
                    resolvedE2ee = defaultE2ee.isEmpty() ? "" : SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX.trim();
                    editor.putString("e2ee_key_hex", resolvedE2ee);
                    resolvedDevSpki = defaultDevSpki;
                    editor.putString("device_spki_sha256", resolvedDevSpki);
                    resolvedSecret = defaultSecret;
                    editor.putString("secret_hex", resolvedSecret);
                } else {
                    if (!defaultE2ee.isEmpty() && (compiledE2eeChanged || existingE2ee.isEmpty())) {
                        resolvedE2ee = SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX.trim();
                        editor.putString("e2ee_key_hex", resolvedE2ee);
                    }
                    if (!defaultDevSpki.isEmpty() && (compiledDevSpkiChanged || existingDevSpki.isEmpty())) {
                        resolvedDevSpki = defaultDevSpki;
                        editor.putString("device_spki_sha256", resolvedDevSpki);
                    }
                    if (!defaultSecret.isEmpty() && (compiledSecretChanged || existingSecret.isEmpty())) {
                        resolvedSecret = defaultSecret;
                        editor.putString("secret_hex", resolvedSecret);
                    }
                }
                if (hasCompiledDefaults || ownerExplicitlyChanged) {
                    editor.putString(KEY_LAST_SEALED_E2EE_SHA256, defaultE2eeSha);
                    editor.putString(KEY_LAST_SEALED_DEVICE_SPKI, defaultDevSpki);
                    editor.putString(KEY_LAST_SEALED_SECRET_SHA256, defaultSecretSha);
                }

                String existingNickPref = safeTrim(safeGetString(prefs, "device_nickname", "")).toLowerCase(Locale.ROOT);
                String lastSealedNick = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_DEVICE_NICKNAME, "")).toLowerCase(Locale.ROOT);
                boolean compiledNickSwitched = !defaultNick.isEmpty()
                        && (!lastSealedNick.isEmpty()
                            ? !defaultNick.equals(lastSealedNick)
                            : (!"phone".equals(defaultNick) && !defaultNick.equals(existingNickPref)));
                boolean blankOwnerReset = ownerExplicitlyChanged && !hasCompiledDefaults;

                if (blankOwnerReset || compiledNickSwitched) {
                    resolvedNick = defaultNick;
                    editor.putString("device_nickname", resolvedNick);
                } else if (isNonEmpty(defaultNick) && (
                        existingNickPref.isEmpty()
                        || (!lastSealedNick.isEmpty() && existingNickPref.equals(lastSealedNick)))) {
                    resolvedNick = defaultNick;
                    editor.putString("device_nickname", resolvedNick);
                }
                if (hasCompiledDefaults || ownerExplicitlyChanged || isNonEmpty(defaultNick)) {
                    editor.putString(KEY_LAST_SEALED_DEVICE_NICKNAME, defaultNick);
                }

                String existingWsPref = safeTrim(safeGetString(prefs, "ws_url", ""));
                String lastSealedWs = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_WS_URL, ""));
                boolean staleQuickTunnelInWs = defaultWs.isEmpty()
                        && !existingWsPref.isEmpty()
                        && (isQuickTunnelUrl(existingWsPref)
                            || (!defaultTunnel.isEmpty()
                                && normalizeUrlForCompare(existingWsPref).equals(normalizeUrlForCompare(defaultTunnel))));
                if (blankOwnerReset || compiledNickSwitched) {
                    resolvedWs = defaultWs;
                    editor.putString("ws_url", resolvedWs);
                } else if (staleQuickTunnelInWs) {
                    resolvedWs = "";
                    editor.putString("ws_url", "");
                } else if (!defaultWs.isEmpty() && existingWsPref.isEmpty()) {
                    resolvedWs = defaultWs;
                    editor.putString("ws_url", resolvedWs);
                } else if (defaultWs.isEmpty()
                        && !lastSealedWs.isEmpty()
                        && existingWsPref.equals(lastSealedWs)
                        && hasAnyTransportDefault) {
                    resolvedWs = "";
                    editor.putString("ws_url", "");
                }
                if (hasCompiledDefaults || ownerExplicitlyChanged) {
                    editor.putString(KEY_LAST_SEALED_WS_URL, defaultWs);
                }

                String existingTunnelPref = safeTrim(safeGetString(prefs, KEY_TUNNEL_WS_URL, ""));
                String lastSealedTunnel = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_TUNNEL_WS_URL, ""));
                if (blankOwnerReset || compiledNickSwitched) {
                    resolvedTunnel = defaultTunnel;
                    editor.putString(KEY_TUNNEL_WS_URL, resolvedTunnel);
                } else if (!defaultTunnel.isEmpty()
                        && (existingTunnelPref.isEmpty()
                            || (!lastSealedTunnel.isEmpty() && existingTunnelPref.equals(lastSealedTunnel)))) {
                    resolvedTunnel = defaultTunnel;
                    editor.putString(KEY_TUNNEL_WS_URL, resolvedTunnel);
                } else if (defaultTunnel.isEmpty()
                        && !lastSealedTunnel.isEmpty()
                        && existingTunnelPref.equals(lastSealedTunnel)
                        && hasAnyTransportDefault) {
                    resolvedTunnel = "";
                    editor.putString(KEY_TUNNEL_WS_URL, "");
                }
                if (hasCompiledDefaults || ownerExplicitlyChanged) {
                    editor.putString(KEY_LAST_SEALED_TUNNEL_WS_URL, defaultTunnel);
                }

                String existingLanPref = safeTrim(safeGetString(prefs, KEY_LAN_WS_URL, ""));
                String lastSealedLan = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_LAN_WS_URL, ""));
                if (blankOwnerReset || compiledNickSwitched) {
                    resolvedLan = defaultLan;
                    editor.putString(KEY_LAN_WS_URL, resolvedLan);
                } else if (!defaultLan.isEmpty()
                        && (existingLanPref.isEmpty()
                            || (!lastSealedLan.isEmpty() && existingLanPref.equals(lastSealedLan)))) {
                    resolvedLan = defaultLan;
                    editor.putString(KEY_LAN_WS_URL, resolvedLan);
                } else if (defaultLan.isEmpty()
                        && !lastSealedLan.isEmpty()
                        && existingLanPref.equals(lastSealedLan)
                        && hasAnyTransportDefault) {
                    resolvedLan = "";
                    editor.putString(KEY_LAN_WS_URL, "");
                }
                if (hasCompiledDefaults || ownerExplicitlyChanged) {
                    editor.putString(KEY_LAST_SEALED_LAN_WS_URL, defaultLan);
                }

                String existingBeaconPref = safeTrim(safeGetString(prefs, KEY_CCB1_BEACON, ""));
                String lastSealedBeacon = safeTrim(safeGetString(prefs, KEY_LAST_SEALED_CCB1_BEACON, ""));
                if (beaconKeyChanged) {
                    resolvedBeacon = defaultBeacon;
                    editor.putString(KEY_CCB1_BEACON, resolvedBeacon);
                    safePutLong(editor, KEY_CCB1_LAST_SEQ, 0L);
                    safePutLong(editor, KEY_CCB1_LAST_TS_MS, 0L);
                } else if (!defaultBeacon.isEmpty()
                        && (existingBeaconPref.isEmpty()
                            || (!lastSealedBeacon.isEmpty() && existingBeaconPref.equals(lastSealedBeacon)))) {
                    resolvedBeacon = defaultBeacon;
                    editor.putString(KEY_CCB1_BEACON, resolvedBeacon);
                } else if (defaultBeacon.isEmpty()
                        && !lastSealedBeacon.isEmpty()
                        && existingBeaconPref.equals(lastSealedBeacon)) {
                    resolvedBeacon = "";
                    editor.putString(KEY_CCB1_BEACON, "");
                }
                if (deviceIdentityChanged || compiledNickSwitched) {
                    editor.putString(KEY_LKG_KIND, "");
                    editor.putString(KEY_LKG_WS_URL, "");
                    safePutLong(editor, KEY_LKG_SUCCEEDED_AT_MS, 0L);
                    editor.putString(KEY_SUBSLOT_DEVICE_ID, "");
                    editor.putString(KEY_CACHED_PEERS_JSON, "");
                    editor.putString(KEY_LAST_TRANSPORT_BANNER, "");
                }
                if (hasCompiledDefaults || ownerExplicitlyChanged) {
                    editor.putString(KEY_LAST_SEALED_CCB1_BEACON, defaultBeacon);
                }

                resolvedOwnerSpki = SealedConfig.OWNER_ECDSA_SPKI_B64;
                editor.putString(KEY_SEALED_OWNER_SPKI_B64, resolvedOwnerSpki);
                if (!compiledDefaultsSha.isEmpty()) {
                    editor.putString(KEY_SEALED_DEFAULTS_SHA256, compiledDefaultsSha);
                }
                final SharedPreferences.Editor migrationEditor = editor;
                synchronized (WRITE_LOCK) {
                    flushDurable(migrationEditor);
                }
            }
        }

        this.wsUrl = resolvedWs;
        this.tunnelWsUrl = safeTrim(resolvedTunnel);
        this.lanWsUrl = safeTrim(resolvedLan);
        this.ccb1Beacon = safeTrim(resolvedBeacon);
        this.ccb1AutoFetchEnabled = safeGetBoolean(prefs, KEY_CCB1_AUTO_FETCH_ENABLED, defaultAutoFetch);
        this.ccb1LastSeq = Math.max(0L, safeGetLong(prefs, KEY_CCB1_LAST_SEQ, 0L));
        this.ccb1LastTsMs = Math.max(0L, safeGetLong(prefs, KEY_CCB1_LAST_TS_MS, 0L));
        this.lkgKind = safeTrim(safeGetString(prefs, KEY_LKG_KIND, ""));
        this.lkgWsUrl = safeTrim(safeGetString(prefs, KEY_LKG_WS_URL, ""));
        this.lkgSucceededAtMs = Math.max(0L, safeGetLong(prefs, KEY_LKG_SUCCEEDED_AT_MS, 0L));
        this.subslotDeviceId = safeTrim(safeGetString(prefs, KEY_SUBSLOT_DEVICE_ID, ""));
        this.lastTransportBanner = safeTrim(safeGetString(prefs, KEY_LAST_TRANSPORT_BANNER, ""));
        this.secretHex = safeTrim(resolvedSecret);
        this.e2eeKeyHex = safeTrim(resolvedE2ee);
        this.deviceNickname = resolvedNick;
        this.deviceSpkiSha256 = safeTrim(resolvedDevSpki);
        this.sealedOwnerSpkiB64 = safeTrim(resolvedOwnerSpki);
        boolean hasOwnerTrust = SealedConfig.SEALED_MODE
                || (!this.sealedOwnerSpkiB64.isEmpty()
                        && !this.secretHex.isEmpty()
                        && !this.e2eeKeyHex.isEmpty());
        this.allowMainDisplay = safeGetBoolean(
                prefs, "allow_main_display", resolveDefaultAllowMainDisplay(hasOwnerTrust));
        this.keepScreenAwakeDuringSession = safeGetBoolean(
                prefs, KEY_KEEP_SCREEN_AWAKE_DURING_SESSION, DEFAULT_KEEP_SCREEN_AWAKE_DURING_SESSION);
        this.wakeScreenForSession = safeGetBoolean(
                prefs, KEY_WAKE_SCREEN_FOR_SESSION, DEFAULT_WAKE_SCREEN_FOR_SESSION);
        this.notificationsEnabled = safeGetBoolean(prefs, "notifications_enabled", true);
        String rawTheme = THEME_SYSTEM;
        if (prefs != null) {
            try {
                rawTheme = prefs.getString("theme_mode", THEME_SYSTEM);
            } catch (RuntimeException ignored) {
                rawTheme = THEME_SYSTEM;
            }
        }
        this.themeMode = normalizeThemeMode(rawTheme);
        this.blockedPackages = parseBlockedPackages(safeGetString(prefs, KEY_BLOCKED_PACKAGES, ""));
        this.revokedSpkis = parseRevokedSpkis(safeGetString(prefs, KEY_REVOKED_SPKIS, ""));
        this.minStreamCertEpoch = parseMinStreamCertEpoch(safeGetString(prefs, KEY_MIN_STREAM_CERT_EPOCH, "1"));
        this.paused = safeGetBoolean(prefs, KEY_PAUSED, false);
        this.relayEnabled = safeGetBoolean(prefs, KEY_RELAY_ENABLED, false);
        String rawCachedPeers = safeGetString(prefs, KEY_CACHED_PEERS_JSON, "");
        this.cachedPeersJson = rawCachedPeers.getBytes(StandardCharsets.UTF_8).length <= MAX_CACHED_PEERS_JSON_BYTES
                ? rawCachedPeers
                : "";
    }

    static boolean resolveDefaultAllowMainDisplay(boolean hasOwnerTrust) {
        return hasOwnerTrust;
    }

    private static String safeGetString(SharedPreferences p, String key, String def) {
        if (p == null) {
            return def == null ? "" : def;
        }
        try {
            String v = p.getString(key, def);
            return v == null ? (def == null ? "" : def) : v;
        } catch (RuntimeException ignored) {
            return def == null ? "" : def;
        }
    }

    private static boolean safeGetBoolean(SharedPreferences p, String key, boolean def) {
        if (p == null) {
            return def;
        }
        try {
            return p.getBoolean(key, def);
        } catch (RuntimeException ignored) {
            return def;
        }
    }

    private static String readOptionalDefaultString(String fieldName) {
        try {
            java.lang.reflect.Field f = SealedPairingDefaults.class.getDeclaredField(fieldName);
            f.setAccessible(true);
            Object v = f.get(null);
            return v instanceof String ? safeTrim((String) v) : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean readOptionalDefaultBoolean(String fieldName, boolean def) {
        try {
            java.lang.reflect.Field f = SealedPairingDefaults.class.getDeclaredField(fieldName);
            f.setAccessible(true);
            Object v = f.get(null);
            return v instanceof Boolean ? (Boolean) v : def;
        } catch (Throwable ignored) {
            return def;
        }
    }

    private static long safeGetLong(SharedPreferences p, String key, long def) {
        if (p == null) {
            return def;
        }
        try {
            java.lang.reflect.Method m = p.getClass().getMethod("getLong", String.class, long.class);
            Object v = m.invoke(p, key, def);
            if (v instanceof Number) {
                return ((Number) v).longValue();
            }
        } catch (NoSuchMethodException ignored) {
            // Minimal JDK test stubs omit getLong; fall back to string representation.
        } catch (Throwable ignored) {
            return def;
        }
        String raw = safeGetString(p, key, "");
        if (raw.isEmpty()) {
            return def;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static void safePutLong(SharedPreferences.Editor ed, String key, long val) {
        if (ed == null) {
            return;
        }
        try {
            java.lang.reflect.Method m = ed.getClass().getMethod("putLong", String.class, long.class);
            m.invoke(ed, key, val);
            return;
        } catch (NoSuchMethodException ignored) {
            // Minimal JDK test stubs omit putLong; fall back to string representation.
        } catch (Throwable ignored) {
            // Fall back to putString on exotic wrappers.
        }
        ed.putString(key, Long.toString(val));
    }

    /**
     * Identifies transient Android Keystore / lock-state / credential-encrypted storage failures.
     * Callers MUST preserve persisted paired vault credentials on these errors instead of wiping.
     */
    static boolean isTransientKeystoreError(Throwable t) {
        Throwable cur = t;
        for (int depth = 0; cur != null && depth < 8; depth++) {
            String cls = cur.getClass().getName().toLowerCase(Locale.ROOT);
            String msg = cur.getMessage() == null ? "" : cur.getMessage().toLowerCase(Locale.ROOT);
            if (cls.contains("usernotauthenticated")
                    || cls.contains("keystoreexception")
                    || cls.contains("strongboxunavailable")
                    || cls.contains("providerexception")
                    || cls.contains("keypermanentlyinvalidated")
                    || cls.contains("invalidkeyexception")) {
                return true;
            }
            if (msg.contains("keystore")
                    || msg.contains("temporarily locked")
                    || msg.contains("user not authenticated")
                    || msg.contains("device locked")
                    || msg.contains("keymaster")
                    || msg.contains("keymint")
                    || msg.contains("direct boot")
                    || msg.contains("credential encrypted")
                    || msg.contains("ce storage")) {
                return true;
            }
            Throwable next = cur.getCause();
            if (next == cur) {
                break;
            }
            cur = next;
        }
        return false;
    }

    private static boolean isNonEmpty(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static String safeTrim(String s) {
        return s == null ? "" : s.trim();
    }

    private static String sha256HexOrEmpty(String value) {
        String clean = safeTrim(value);
        if (clean.isEmpty()) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(clean.getBytes(StandardCharsets.UTF_8));
            return SealedConfig.toLowerHex(digest);
        } catch (Exception e) {
            return "";
        }
    }

    private static String normalizeUrlForCompare(String url) {
        String clean = safeTrim(url);
        if (clean.isEmpty()) {
            return "";
        }
        try {
            URI uri = URI.create(clean);
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT).replaceAll("\\.+$", "");
            int port = uri.getPort();
            String path = uri.getRawPath() == null ? "" : uri.getRawPath().replaceAll("/+$", "");
            if (host.isEmpty()) {
                return clean.toLowerCase(Locale.ROOT).replaceAll("/+$", "");
            }
            boolean isDefaultPort = (("https".equals(scheme) || "wss".equals(scheme)) && port == 443)
                    || (("http".equals(scheme) || "ws".equals(scheme)) && port == 80);
            String portPart = (port > 0 && !isDefaultPort) ? (":" + port) : "";
            return scheme + "://" + host + portPart + path;
        } catch (IllegalArgumentException ignored) {
            return clean.toLowerCase(Locale.ROOT).replaceAll("/+$", "");
        }
    }

    private static boolean isQuickTunnelUrl(String url) {
        String clean = safeTrim(url);
        if (clean.isEmpty()) {
            return false;
        }
        try {
            String host = URI.create(clean).getHost();
            if (host == null) {
                return false;
            }
            String norm = host.toLowerCase(Locale.ROOT).replaceAll("\\.+$", "");
            return norm.endsWith(QUICK_TUNNEL_HOST_SUFFIX);
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private static String computeCompiledDefaultsSha256() {
        String e2ee = safeTrim(SealedPairingDefaults.DEFAULT_E2EE_MASTER_KEY_HEX).toLowerCase(Locale.ROOT);
        String devSpki = safeTrim(SealedPairingDefaults.DEFAULT_DEVICE_SPKI_SHA256).toLowerCase(Locale.ROOT);
        String ws = safeTrim(SealedPairingDefaults.DEFAULT_RELAY_WS_URL);
        String sec = safeTrim(SealedPairingDefaults.DEFAULT_RELAY_SECRET_HEX);
        String tunnel = readOptionalDefaultString("DEFAULT_TUNNEL_WS_URL");
        String lan = readOptionalDefaultString("DEFAULT_LAN_WS_URL");
        String beacon = readOptionalDefaultString("DEFAULT_CCB1_BEACON");
        String nick = safeTrim(SealedPairingDefaults.DEFAULT_DEVICE_NICKNAME).toLowerCase(Locale.ROOT);
        if (e2ee.isEmpty() && devSpki.isEmpty() && ws.isEmpty() && sec.isEmpty()
                && tunnel.isEmpty() && lan.isEmpty() && beacon.isEmpty() && nick.isEmpty()) {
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
            if (!tunnel.isEmpty() || !lan.isEmpty() || !beacon.isEmpty()) {
                material = material + "|" + tunnel + "|" + lan + "|" + beacon;
            }
            if (!nick.isEmpty()) {
                material = material + "|nick:" + nick;
            }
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
    String tunnelWsUrl() { return tunnelWsUrl == null ? "" : tunnelWsUrl; }
    String lanWsUrl() { return lanWsUrl == null ? "" : lanWsUrl; }
    String ccb1Beacon() { return ccb1Beacon == null ? "" : ccb1Beacon; }
    boolean ccb1AutoFetchEnabled() { return ccb1AutoFetchEnabled; }
    long ccb1LastSeq() { return ccb1LastSeq; }
    long ccb1LastTsMs() { return ccb1LastTsMs; }
    String lkgKind() { return lkgKind == null ? "" : lkgKind; }
    String lkgWsUrl() { return lkgWsUrl == null ? "" : lkgWsUrl; }
    long lkgSucceededAtMs() { return lkgSucceededAtMs; }
    String subslotDeviceId() { return subslotDeviceId == null ? "" : subslotDeviceId; }
    String lastTransportBanner() { return lastTransportBanner == null ? "" : lastTransportBanner; }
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
    boolean isRelayEnabled() { return relayEnabled; }
    String cachedPeersJson() { return cachedPeersJson == null ? "" : cachedPeersJson; }

    private static void flushDurable(SharedPreferences.Editor ed) {
        if (ed == null) {
            return;
        }
        try {
            java.lang.reflect.Method commitMethod = ed.getClass().getMethod("commit");
            Object res = commitMethod.invoke(ed);
            if (!(res instanceof Boolean) || Boolean.TRUE.equals(res)) {
                return;
            }
        } catch (NoSuchMethodException ignored) {
            // Minimal JDK test stubs only expose apply().
        } catch (Throwable ignored) {
            // Fall back to apply() if commit() fails on an exotic wrapper.
        }
        ed.apply();
    }

    void setBlockedPackages(Collection<String> packages) {
        Set<String> normalized = normalizeBlockedPackages(packages);
        final String serialized = String.join(",", normalized);
        synchronized (WRITE_LOCK) {
            this.blockedPackages = normalized;
            flushDurable(prefs.edit().putString(KEY_BLOCKED_PACKAGES, serialized));
        }
    }

    void setPaused(boolean isPaused) {
        synchronized (WRITE_LOCK) {
            this.paused = isPaused;
            flushDurable(prefs.edit().putBoolean(KEY_PAUSED, isPaused));
        }
    }

    void updateFailoverTransports(String newTunnelWsUrl, String newLanWsUrl, String newCcb1Beacon) {
        synchronized (WRITE_LOCK) {
            SharedPreferences.Editor ed = prefs.edit();
            if (newTunnelWsUrl != null) {
                String clean = newTunnelWsUrl.trim();
                if (clean.isEmpty() || isValidRelayWsUrl(clean)) {
                    this.tunnelWsUrl = clean;
                    ed.putString(KEY_TUNNEL_WS_URL, clean);
                }
            }
            if (newLanWsUrl != null) {
                String clean = newLanWsUrl.trim();
                if (clean.isEmpty() || isValidRelayWsUrl(clean)) {
                    this.lanWsUrl = clean;
                    ed.putString(KEY_LAN_WS_URL, clean);
                }
            }
            if (newCcb1Beacon != null) {
                String clean = newCcb1Beacon.trim();
                this.ccb1Beacon = clean;
                ed.putString(KEY_CCB1_BEACON, clean);
            }
            flushDurable(ed);
        }
    }

    void setSubslotDeviceId(String id) {
        final String clean = id == null ? "" : id.trim();
        synchronized (WRITE_LOCK) {
            this.subslotDeviceId = clean;
            flushDurable(prefs.edit().putString(KEY_SUBSLOT_DEVICE_ID, clean));
        }
    }

    void setStickyLkg(String kind, String wsUrl, long succeededAtMs) {
        final String cleanKind = kind == null ? "" : kind.trim().toLowerCase(Locale.ROOT);
        final String cleanUrl = wsUrl == null ? "" : wsUrl.trim();
        if (cleanKind.isEmpty() || !isValidRelayWsUrl(cleanUrl)) {
            return;
        }
        synchronized (WRITE_LOCK) {
            this.lkgKind = cleanKind;
            this.lkgWsUrl = cleanUrl;
            this.lkgSucceededAtMs = Math.max(0L, succeededAtMs);
            SharedPreferences.Editor ed = prefs.edit()
                    .putString(KEY_LKG_KIND, cleanKind)
                    .putString(KEY_LKG_WS_URL, cleanUrl);
            safePutLong(ed, KEY_LKG_SUCCEEDED_AT_MS, this.lkgSucceededAtMs);
            flushDurable(ed);
        }
    }

    void clearStickyLkg() {
        synchronized (WRITE_LOCK) {
            this.lkgKind = "";
            this.lkgWsUrl = "";
            this.lkgSucceededAtMs = 0L;
            SharedPreferences.Editor ed = prefs.edit()
                    .putString(KEY_LKG_KIND, "")
                    .putString(KEY_LKG_WS_URL, "");
            safePutLong(ed, KEY_LKG_SUCCEEDED_AT_MS, 0L);
            flushDurable(ed);
        }
    }

    void setCcb1AutoFetchEnabled(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.ccb1AutoFetchEnabled = enabled;
            flushDurable(prefs.edit().putBoolean(KEY_CCB1_AUTO_FETCH_ENABLED, enabled));
        }
    }

    void updateCcb1Cursor(long seq, long tsMs) {
        synchronized (WRITE_LOCK) {
            long cleanSeq = Math.max(0L, seq);
            long cleanTs = Math.max(0L, tsMs);
            if (cleanSeq > this.ccb1LastSeq || (cleanSeq == this.ccb1LastSeq && cleanTs > this.ccb1LastTsMs)) {
                this.ccb1LastSeq = cleanSeq;
                this.ccb1LastTsMs = cleanTs;
                SharedPreferences.Editor ed = prefs.edit();
                safePutLong(ed, KEY_CCB1_LAST_SEQ, cleanSeq);
                safePutLong(ed, KEY_CCB1_LAST_TS_MS, cleanTs);
                flushDurable(ed);
            }
        }
    }

    void setLastTransportBanner(String banner) {
        final String clean = banner == null ? "" : banner.trim();
        synchronized (WRITE_LOCK) {
            this.lastTransportBanner = clean;
            flushDurable(prefs.edit().putString(KEY_LAST_TRANSPORT_BANNER, clean));
        }
    }

    void setKeepScreenAwakeDuringSession(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.keepScreenAwakeDuringSession = enabled;
            flushDurable(prefs.edit().putBoolean(KEY_KEEP_SCREEN_AWAKE_DURING_SESSION, enabled));
        }
    }

    void setWakeScreenForSession(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.wakeScreenForSession = enabled;
            flushDurable(prefs.edit().putBoolean(KEY_WAKE_SCREEN_FOR_SESSION, enabled));
        }
    }

    void setAllowMainDisplay(boolean allowMain) {
        synchronized (WRITE_LOCK) {
            this.allowMainDisplay = allowMain;
            flushDurable(prefs.edit().putBoolean("allow_main_display", allowMain));
        }
    }

    void setCachedPeersJson(String json) {
        final String clean = json == null ? "" : json.trim();
        if (clean.getBytes(StandardCharsets.UTF_8).length > MAX_CACHED_PEERS_JSON_BYTES) {
            return;
        }
        synchronized (WRITE_LOCK) {
            this.cachedPeersJson = clean;
            flushDurable(prefs.edit().putString(KEY_CACHED_PEERS_JSON, clean));
        }
    }

    void setRelayEnabled(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.relayEnabled = enabled;
            flushDurable(prefs.edit().putBoolean(KEY_RELAY_ENABLED, enabled));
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
            flushDurable(prefs.edit()
                    .putString("ws_url", cleanUrl)
                    .putString("secret_hex", cleanSec)
                    .putString("e2ee_key_hex", cleanE2ee)
                    .putBoolean("allow_main_display", allowMain));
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
            flushDurable(prefs.edit()
                    .putString("ws_url", cleanUrl)
                    .putString("secret_hex", cleanSec)
                    .putString("e2ee_key_hex", cleanE2ee)
                    .putBoolean("allow_main_display", allowMain));
        }
    }

    void setDeviceNickname(String nickname) {
        final String cleanNick = nickname == null ? "" : nickname.trim().toLowerCase(Locale.ROOT);
        if (cleanNick.isEmpty()) return;
        synchronized (WRITE_LOCK) {
            this.deviceNickname = cleanNick;
            flushDurable(prefs.edit().putString("device_nickname", cleanNick));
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
            flushDurable(prefs.edit()
                    .putString("device_nickname", persistedNick)
                    .putString("device_spki_sha256", cleanSpki));
        }
    }

    void setNotificationsEnabled(boolean enabled) {
        synchronized (WRITE_LOCK) {
            this.notificationsEnabled = enabled;
            flushDurable(prefs.edit().putBoolean("notifications_enabled", enabled));
        }
    }

    void setThemeMode(String mode) {
        final String m = normalizeThemeMode(mode);
        synchronized (WRITE_LOCK) {
            this.themeMode = m;
            flushDurable(prefs.edit().putString("theme_mode", m));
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
            final String rawTunnel = obj.has(KEY_TUNNEL_WS_URL) ? obj.optString(KEY_TUNNEL_WS_URL, "") : "";
            final String cleanTunnel = rawTunnel == null ? "" : rawTunnel.trim();
            final boolean hasTunnel = !cleanTunnel.isEmpty()
                    && !"null".equalsIgnoreCase(cleanTunnel)
                    && isValidRelayWsUrl(cleanTunnel);
            final String rawLan = obj.has(KEY_LAN_WS_URL) ? obj.optString(KEY_LAN_WS_URL, "") : "";
            final String cleanLan = rawLan == null ? "" : rawLan.trim();
            final boolean hasLan = !cleanLan.isEmpty()
                    && !"null".equalsIgnoreCase(cleanLan)
                    && isValidRelayWsUrl(cleanLan);
            final String rawBeacon = obj.has(KEY_CCB1_BEACON) ? obj.optString(KEY_CCB1_BEACON, "") : "";
            final String cleanBeacon = rawBeacon == null ? "" : rawBeacon.trim();
            final boolean hasBeacon = !cleanBeacon.isEmpty() && !"null".equalsIgnoreCase(cleanBeacon);
            final boolean hasValidBeaconPrefix = hasBeacon
                    && cleanBeacon.startsWith(CCB1_PREFIX)
                    && cleanBeacon.length() > CCB1_PREFIX.length();
            final boolean hasRelayUrl = isValidRelayWsUrl(url);
            if (!isValidRelaySecretHex(sec)
                    || (!hasRelayUrl && !hasTunnel && !hasLan && !hasValidBeaconPrefix)) {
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
            final String rawSubslot = obj.has(KEY_SUBSLOT_DEVICE_ID) ? obj.optString(KEY_SUBSLOT_DEVICE_ID, "") : "";
            final String cleanSubslot = rawSubslot == null ? "" : rawSubslot.trim();
            final boolean hasSubslot = !cleanSubslot.isEmpty() && !"null".equalsIgnoreCase(cleanSubslot);
            final String cleanUrl = url;
            final String cleanSec = sec;
            synchronized (WRITE_LOCK) {
                final String effE2ee = hasE2ee ? jsonE2ee : safeTrim(this.e2eeKeyHex);
                if (hasRelayUrl) {
                    this.wsUrl = cleanUrl;
                }
                this.secretHex = cleanSec;
                this.e2eeKeyHex = effE2ee;
                this.allowMainDisplay = allowMain;
                if (hasIdentity) {
                    if (!cleanNick.isEmpty()) {
                        this.deviceNickname = cleanNick;
                    }
                    this.deviceSpkiSha256 = cleanSpki;
                }
                if (hasTunnel) {
                    this.tunnelWsUrl = cleanTunnel;
                }
                if (hasLan) {
                    this.lanWsUrl = cleanLan;
                }
                if (hasValidBeaconPrefix) {
                    this.ccb1Beacon = cleanBeacon;
                }
                if (hasSubslot) {
                    this.subslotDeviceId = cleanSubslot;
                }
                final String persistedNick = this.deviceNickname;
                SharedPreferences.Editor ed = prefs.edit()
                        .putString("secret_hex", cleanSec)
                        .putString("e2ee_key_hex", effE2ee)
                        .putBoolean("allow_main_display", allowMain);
                if (hasRelayUrl) {
                    ed.putString("ws_url", cleanUrl);
                }
                if (hasIdentity) {
                    ed.putString("device_nickname", persistedNick)
                            .putString("device_spki_sha256", cleanSpki);
                }
                if (hasTunnel) {
                    ed.putString(KEY_TUNNEL_WS_URL, cleanTunnel);
                }
                if (hasLan) {
                    ed.putString(KEY_LAN_WS_URL, cleanLan);
                }
                if (hasValidBeaconPrefix) {
                    ed.putString(KEY_CCB1_BEACON, cleanBeacon);
                }
                if (hasSubslot) {
                    ed.putString(KEY_SUBSLOT_DEVICE_ID, cleanSubslot);
                }
                flushDurable(ed);
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    boolean isPostUpdateRecoveryPending() {
        return prefs.getBoolean(KEY_POST_UPDATE_RECOVERY_PENDING, false);
    }

    void markPostUpdateRecoveryPending(long tsMs) {
        synchronized (WRITE_LOCK) {
            flushDurable(prefs.edit()
                    .putBoolean(KEY_POST_UPDATE_RECOVERY_PENDING, true)
                    .putString(KEY_POST_UPDATE_RECOVERY_TS_MS, String.valueOf(Math.max(0L, tsMs))));
        }
    }

    void clearPostUpdateRecoveryPending() {
        synchronized (WRITE_LOCK) {
            flushDurable(prefs.edit()
                    .putBoolean(KEY_POST_UPDATE_RECOVERY_PENDING, false));
        }
    }
}
