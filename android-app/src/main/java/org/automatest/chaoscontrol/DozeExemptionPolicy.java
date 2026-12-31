package org.automatest.chaoscontrol;

import org.automatest.chaoscontrol.ui.caliber.CaliberMotionSpec;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Pure-JDK Android Doze / OEM battery-optimization & OFreezer exemption guidance policy (#388 / #390 / #405).
 *
 * <p>Strictly adheres to ADR-003 (zero mid-run popups): surfaces an inline, non-intrusive
 * Caliber v2.1 guidance card with a 48dp Fitts action button whenever the local device is not
 * exempted from battery optimizations, an OEM freezer (e.g. OxygenOS OplusHansManager) paused
 * the background relay, or a remote Android peer dropped offline while sleeping.
 */
public final class DozeExemptionPolicy {
    public static final int MIN_TOUCH_TARGET_DP = CaliberMotionSpec.ANDROID_FITTS_MIN_DP;
    public static final boolean MID_RUN_POPUP_ALLOWED = false;
    public static final long SLEEPING_OFFLINE_GRACE_MS = 60_000L;
    public static final String ACTION_REQUEST_EXEMPTION =
            "android.settings.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS";
    public static final String ACTION_SETTINGS_FALLBACK =
            "android.settings.IGNORE_BATTERY_OPTIMIZATION_SETTINGS";
    public static final String ACTION_APP_DETAILS_FALLBACK =
            "android.settings.APPLICATION_DETAILS_SETTINGS";

    public enum OemFamily {
        OXYGEN_COLOR_OS,
        ONE_UI,
        HYPER_OS,
        AOSP
    }

    public static final class DeepLinkTarget {
        public final String packageName;
        public final String className;
        public final String label;

        public DeepLinkTarget(String packageName, String className, String label) {
            this.packageName = packageName;
            this.className = className;
            this.label = label;
        }
    }

    public enum Status {
        EXEMPTED,
        NEEDS_EXEMPTION,
        OEM_FREEZER_WARNING,
        PEER_SLEEPING_HINT
    }

    private DozeExemptionPolicy() {
    }

    public static OemFamily detectOemFamily(String manufacturer) {
        if (manufacturer == null || manufacturer.trim().isEmpty()) {
            return OemFamily.AOSP;
        }
        String low = manufacturer.trim().toLowerCase(Locale.ROOT);
        if (low.contains("oneplus") || low.contains("oppo") || low.contains("realme")) {
            return OemFamily.OXYGEN_COLOR_OS;
        }
        if (low.contains("samsung")) {
            return OemFamily.ONE_UI;
        }
        if (low.contains("xiaomi") || low.contains("redmi") || low.contains("poco")) {
            return OemFamily.HYPER_OS;
        }
        return OemFamily.AOSP;
    }

    public static Status evaluate(
            boolean localIgnoringBatteryOptimizations,
            boolean hasSleepingOfflineAndroidPeer) {
        return evaluate(localIgnoringBatteryOptimizations, hasSleepingOfflineAndroidPeer, false);
    }

    public static Status evaluate(
            boolean localIgnoringBatteryOptimizations,
            boolean hasSleepingOfflineAndroidPeer,
            boolean oemFreezeDetected) {
        if (oemFreezeDetected) {
            return Status.OEM_FREEZER_WARNING;
        }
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
        return shouldShowGuidanceCard(localIgnoringBatteryOptimizations, hasSleepingOfflineAndroidPeer, false);
    }

    public static boolean shouldShowGuidanceCard(
            boolean localIgnoringBatteryOptimizations,
            boolean hasSleepingOfflineAndroidPeer,
            boolean oemFreezeDetected) {
        return evaluate(localIgnoringBatteryOptimizations, hasSleepingOfflineAndroidPeer, oemFreezeDetected)
                != Status.EXEMPTED;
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
            case OEM_FREEZER_WARNING:
                return "OEM background freezer paused the relay";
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
        String checklist = formatChecklistSummary(manufacturer);
        if (status == Status.OEM_FREEZER_WARNING) {
            if (detectOemFamily(manufacturer) == OemFamily.OXYGEN_COLOR_OS) {
                return oem
                        + " (OplusHansManager) froze the relay process while the screen was off (OEM_FREEZE_DETECTED). "
                        + "Allow background activity and disable App Quick Freeze to stop screen-off freezes: "
                        + checklist + ".";
            }
            return oem
                    + " froze the relay process while the screen was off (OEM_FREEZE_DETECTED). "
                    + "Complete the OEM checklist to stop screen-off freezes: "
                    + checklist + ".";
        }
        if (status == Status.NEEDS_EXEMPTION) {
            if (detectOemFamily(manufacturer) == OemFamily.OXYGEN_COLOR_OS) {
                return oem
                        + " (OplusHansManager) can freeze the background relay WebSocket when the screen locks. "
                        + "Allow background activity / disable App Quick Freeze: " + checklist + ".";
            }
            return oem
                    + " Doze can suspend the background relay WebSocket when the screen locks. "
                    + "Recommended settings: " + checklist + ".";
        }
        if (status == Status.PEER_SLEEPING_HINT) {
            return "This phone is Unrestricted, but an offline Android peer may be suspended by "
                    + "OxygenOS, OneUI, HyperOS, or Android Doze. Exempt Chaos Control on that device to stay online while sleeping.";
        }
        return "Unrestricted battery mode is active so the background relay stays connected while sleeping.";
    }

    public static List<String> oemChecklist(String manufacturer) {
        switch (detectOemFamily(manufacturer)) {
            case OXYGEN_COLOR_OS:
                return Collections.unmodifiableList(Arrays.asList(
                        "Allow background activity / disable App Quick Freeze",
                        "Allow auto-launch",
                        "Lock Chaos Control in Recents"));
            case ONE_UI:
                return Collections.unmodifiableList(Arrays.asList(
                        "Battery: Unrestricted",
                        "Never auto sleeping apps"));
            case HYPER_OS:
                return Collections.unmodifiableList(Arrays.asList(
                        "Autostart: Enabled",
                        "Battery saver: No restrictions"));
            case AOSP:
            default:
                return Collections.unmodifiableList(Collections.singletonList(
                        "Battery usage: Unrestricted"));
        }
    }

    public static String formatChecklistSummary(String manufacturer) {
        List<String> steps = oemChecklist(manufacturer);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < steps.size(); i++) {
            if (i > 0) {
                sb.append(" + ");
            }
            sb.append(steps.get(i));
        }
        return sb.toString();
    }

    public static List<DeepLinkTarget> oemDeepLinkTargets(String manufacturer) {
        switch (detectOemFamily(manufacturer)) {
            case OXYGEN_COLOR_OS:
                return Collections.unmodifiableList(Arrays.asList(
                        new DeepLinkTarget(
                                "com.oplus.battery",
                                "com.oplus.powermanager.fuelgaue.PowerUsageModelActivity",
                                "OxygenOS Battery Settings"),
                        new DeepLinkTarget(
                                "com.coloros.safecenter",
                                "com.coloros.safecenter.permission.startup.StartupAppListActivity",
                                "ColorOS Auto-Launch Settings")));
            case ONE_UI:
                return Collections.unmodifiableList(Collections.singletonList(
                        new DeepLinkTarget(
                                "com.samsung.android.lool",
                                "com.samsung.android.sm.battery.ui.BatteryActivity",
                                "OneUI Background Usage Limits")));
            case HYPER_OS:
                return Collections.unmodifiableList(Collections.singletonList(
                        new DeepLinkTarget(
                                "com.miui.securitycenter",
                                "com.miui.permcenter.autostart.AutoStartManagementActivity",
                                "HyperOS Autostart Settings")));
            case AOSP:
            default:
                return Collections.emptyList();
        }
    }

    public static String actionLabel(Status status) {
        if (status == Status.OEM_FREEZER_WARNING) {
            return "Open OEM Battery Settings";
        }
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
