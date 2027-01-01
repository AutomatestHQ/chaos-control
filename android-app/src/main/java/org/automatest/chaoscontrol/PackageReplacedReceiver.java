package org.automatest.chaoscontrol;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * Non-exported MY_PACKAGE_REPLACED & BOOT_COMPLETED receiver that restarts ChaosRelayService
 * after an APK self-update or device reboot only when SealedConfig is valid, relay_enabled is
 * persisted true, and at least one valid transport endpoint + secret are configured.
 */
public final class PackageReplacedReceiver extends BroadcastReceiver {
    private static final String TAG = "ChaosControl";
    static final String ACTION_MY_PACKAGE_REPLACED = "android.intent.action.MY_PACKAGE_REPLACED";
    static final String ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED";
    static final String ACTION_FLEET_INSTALL_STATUS = "org.automatest.chaoscontrol.FLEET_INSTALL_STATUS";
    private static final String EXTRA_STATUS = "android.content.pm.extra.STATUS";
    private static final String EXTRA_INTENT = "android.intent.extra.INTENT";
    private static final int STATUS_PENDING_USER_ACTION = -1;
    private static final int STATUS_SUCCESS = 0;

    static boolean isRestartAction(String action) {
        return ACTION_MY_PACKAGE_REPLACED.equals(action)
                || ACTION_BOOT_COMPLETED.equals(action);
    }

    static boolean isSealedRuntimeValid() {
        if (!SealedConfig.SEALED_MODE) {
            return false;
        }
        try {
            SealedConfig.assertSealedOrThrow();
            return true;
        } catch (SecurityException ignored) {
            return false;
        }
    }

    static boolean hasValidRelayConfig(String wsUrl, String secretHex) {
        return ChaosConfigStore.isValidRelayWsUrl(wsUrl)
                && ChaosConfigStore.isValidRelaySecretHex(secretHex);
    }

    static boolean hasValidRelayConfig(
            String wsUrl,
            String tunnelWsUrl,
            String lanWsUrl,
            String secretHex
    ) {
        return hasValidRelayConfig(wsUrl, tunnelWsUrl, lanWsUrl, "", secretHex);
    }

    static boolean hasValidRelayConfig(
            String wsUrl,
            String tunnelWsUrl,
            String lanWsUrl,
            String ccb1Beacon,
            String secretHex
    ) {
        if (!ChaosConfigStore.isValidRelaySecretHex(secretHex)) {
            return false;
        }
        String cleanBeacon = ccb1Beacon == null ? "" : ccb1Beacon.trim();
        return ChaosConfigStore.isValidRelayWsUrl(wsUrl)
                || ChaosConfigStore.isValidRelayWsUrl(tunnelWsUrl)
                || ChaosConfigStore.isValidRelayWsUrl(lanWsUrl)
                || (cleanBeacon.startsWith("CCB1.")
                    && cleanBeacon.length() > "CCB1.".length());
    }

    static boolean shouldRestartRelay(
            String action,
            boolean sealedMode,
            boolean sealedValid,
            boolean relayEnabled,
            String wsUrl,
            String secretHex
    ) {
        return shouldRestartRelay(action, sealedMode, sealedValid, relayEnabled, wsUrl, "", "", "", secretHex);
    }

    static boolean shouldRestartRelay(
            String action,
            boolean sealedMode,
            boolean sealedValid,
            boolean relayEnabled,
            String wsUrl,
            String tunnelWsUrl,
            String lanWsUrl,
            String secretHex
    ) {
        return shouldRestartRelay(
                action, sealedMode, sealedValid, relayEnabled, wsUrl, tunnelWsUrl, lanWsUrl, "", secretHex);
    }

    static boolean shouldRestartRelay(
            String action,
            boolean sealedMode,
            boolean sealedValid,
            boolean relayEnabled,
            String wsUrl,
            String tunnelWsUrl,
            String lanWsUrl,
            String ccb1Beacon,
            String secretHex
    ) {
        return isRestartAction(action)
                && sealedMode
                && sealedValid
                && relayEnabled
                && hasValidRelayConfig(wsUrl, tunnelWsUrl, lanWsUrl, ccb1Beacon, secretHex);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        String action = intent.getAction();
        if (ACTION_FLEET_INSTALL_STATUS.equals(action)) {
            handleFleetInstallStatus(context, intent);
            return;
        }
        if (!isRestartAction(action)) {
            return;
        }
        boolean sealedValid = isSealedRuntimeValid();
        if (!sealedValid) {
            return;
        }
        ChaosConfigStore cfg = ChaosConfigStore.get(context);
        if (!shouldRestartRelay(
                action,
                SealedConfig.SEALED_MODE,
                sealedValid,
                cfg.isRelayEnabled(),
                cfg.wsUrl(),
                cfg.tunnelWsUrl(),
                cfg.lanWsUrl(),
                cfg.ccb1Beacon(),
                cfg.secretHex())) {
            return;
        }
        Intent svc = new Intent(context, ChaosRelayService.class)
                .setAction(ChaosRelayService.ACTION_START);
        try {
            context.startForegroundService(svc);
            cfg.clearPostUpdateRecoveryPending();
        } catch (RuntimeException exc) {
            Log.w(TAG, "Relay auto-restart skipped: " + exc.getClass().getSimpleName());
            cfg.markPostUpdateRecoveryPending(System.currentTimeMillis());
            notifyPostUpdateRecoveryBestEffort(context, action);
        }
    }

    private static void handleFleetInstallStatus(Context context, Intent intent) {
        try {
            int status = (int) Intent.class
                    .getMethod("getIntExtra", String.class, int.class)
                    .invoke(intent, EXTRA_STATUS, -999);
            if (status == STATUS_PENDING_USER_ACTION) {
                Object rawConfirm = Intent.class
                        .getMethod("getParcelableExtra", String.class)
                        .invoke(intent, EXTRA_INTENT);
                if (rawConfirm instanceof Intent) {
                    Intent confirm = (Intent) rawConfirm;
                    Intent.class.getMethod("addFlags", int.class).invoke(confirm, 0x10000000);
                    Context.class.getMethod("startActivity", Intent.class).invoke(context, confirm);
                }
            } else if (status != STATUS_SUCCESS) {
                Log.w(TAG, "Fleet PackageInstaller status=" + status);
            }
        } catch (Throwable exc) {
            Log.w(TAG, "Fleet install callback skipped: " + exc.getClass().getSimpleName());
        }
    }

    private static void notifyPostUpdateRecoveryBestEffort(Context context, String action) {
        try {
            java.lang.reflect.Method m = ChaosRelayService.class.getDeclaredMethod(
                    "notifyPostUpdateRecovery", Context.class, String.class);
            m.invoke(null, context, action);
        } catch (Throwable ignored) {
            // Minimal JDK test stubs of ChaosRelayService may omit notifyPostUpdateRecovery.
        }
    }
}
