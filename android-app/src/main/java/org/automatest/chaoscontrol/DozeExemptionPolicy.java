package org.automatest.chaoscontrol;

import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;

import java.util.List;
import java.util.Locale;

/**
 * Pure-JDK Android Doze / OEM battery-optimization exemption guidance policy (#388 / #390).
 *
 * <p>Strictly adheres to ADR-003 (zero mid-run popups): surfaces an inline, non-intrusive
 * Caliber v2.1 guidance card with a 48dp Fitts action button whenever the local device is not
 * exempted from battery optimizations or a remote Android peer dropped offline while sleeping.
 */
public final class DozeExemptionPolicy {
    public static final int MIN_TOUCH_TARGET_DP = CaliberMotionSpec.ANDROID_FITTS_MIN_DP;
    public static final boolean MID_RUN_POPUP_ALLOWED = false;
    public static final long SLEEPING_OFFLINE_GRACE_MS = 60_000L;
    public static final String ACTION_REQUEST_EXEMPTION =
            "android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS";
    public static final String ACTION_SETTINGS_FALLBACK =
            "android.settings.IGNORE_BATTERY_OPTIMIZATION_SETTINGS";

    public enum Status {
        EXEMPTED,
        NEEDS_EXEMPTION,
        PEER_SLEEPING_HINT
    }

    private DozeExemptionPolicy() {
    }

    public static Status evaluate(
            boolean localIgnoringBatteryOptimizations,
            boolean hasSleepingOfflineAndroidPeer) {
        if (!localIgnoringBatteryOptimizations) {
            return Status.NEEDS_EXEMPTION;
        }
        if (hasSleepingOfflineAndroidPeer) {
            return Status.PEER_SLEEPING_HINT;
        }
        return Status.EXEMPTED;
    }

    public static boolean shouldShowGuidanceCard(
            boolean localIgnoringBatteryOptimizations,
            boolean hasSleepingOfflineAndroidPeer) {
        return evaluate(localIgnoringBatteryOptimizations, hasSleepingOfflineAndroidPeer) != Status.EXEMPTED;
    }

    public static boolean hasSleepingOfflineAndroidPeer(
            List<ConnectionSnapshot.PeerView> remotePeers,
            long serverTimeMs) {
        if (remotePeers == null || remotePeers.isEmpty()) {
            return false;
        }
        for (ConnectionSnapshot.PeerView peer : remotePeers) {
            if (peer == null || peer.isSelf) {
                continue;
            }
            String plat = peer.platform == null ? "" : peer.platform.trim().toLowerCase(Locale.ROOT);
            boolean isAndroid = "android".equals(plat)
                    || (plat.isEmpty() && "mobile".equalsIgnoreCase(peer.slot));
            if (!isAndroid) {
                continue;
            }
            if (!peer.online && !peer.disconnectedByUser && peer.lastSeenMs > 0L) {
                if (serverTimeMs <= 0L || (serverTimeMs - peer.lastSeenMs) >= SLEEPING_OFFLINE_GRACE_MS) {
                    return true;
                }
            }
        }
        return false;
    }

    public static String headline(Status status) {
        if (status == null) {
            return "Battery optimization: Unrestricted";
        }
        switch (status) {
            case NEEDS_EXEMPTION:
                return "Keep relay awake while screen sleeps";
            case PEER_SLEEPING_HINT:
                return "Offline Android peer may be in OEM Doze";
            case EXEMPTED:
            default:
                return "Battery optimization: Unrestricted (OK)";
        }
    }

    public static String body(Status status, String manufacturer) {
        String oem = normalizeOemLabel(manufacturer);
        if (status == Status.NEEDS_EXEMPTION) {
            return oem
                    + " Doze can suspend the background relay WebSocket when the screen locks. "
                    + "Set Chaos Control battery usage to Unrestricted to keep remote control reachable.";
        }
        if (status == Status.PEER_SLEEPING_HINT) {
            return "This phone is Unrestricted, but an offline Android peer may be suspended by "
                    + "OxygenOS, OneUI, or Android Doze. Exempt Chaos Control on that device to stay online while sleeping.";
        }
        return "Unrestricted battery mode is active so the background relay stays connected while sleeping.";
    }

    public static String actionLabel(Status status) {
        if (status == Status.NEEDS_EXEMPTION) {
            return "Exempt Battery Optimization";
        }
        return "Battery Optimization Settings";
    }

    public static String packageUriString(String packageName) {
        String pkg = (packageName == null || packageName.trim().isEmpty())
                ? "org.automatest.chaoscontrol"
                : packageName.trim();
        return "package:" + pkg;
    }

    static String normalizeOemLabel(String manufacturer) {
        if (manufacturer == null || manufacturer.trim().isEmpty()) {
            return "Android";
        }
        String low = manufacturer.trim().toLowerCase(Locale.ROOT);
        if (low.contains("oneplus") || low.contains("oppo") || low.contains("realme")) {
            return "OxygenOS / Android";
        }
        if (low.contains("samsung")) {
            return "OneUI / Android";
        }
        if (low.contains("xiaomi") || low.contains("redmi") || low.contains("poco")) {
            return "HyperOS / Android";
        }
        return "Android";
    }
}
