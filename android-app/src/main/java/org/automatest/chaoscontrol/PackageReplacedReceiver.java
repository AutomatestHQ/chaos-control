package org.automatest.chaoscontrol;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

/**
 * Non-exported MY_PACKAGE_REPLACED receiver that restarts ChaosRelayService after an APK
 * self-update only when SealedConfig is valid, relay_enabled is persisted true, and a valid
 * relay endpoint + secret are configured.
 */
public final class PackageReplacedReceiver extends BroadcastReceiver {
    private static final String TAG = "ChaosControl";
    static final String ACTION_MY_PACKAGE_REPLACED = Intent.ACTION_MY_PACKAGE_REPLACED;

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

    static boolean shouldRestartRelay(
            String action,
            boolean sealedMode,
            boolean sealedValid,
            boolean relayEnabled,
            String wsUrl,
            String secretHex
    ) {
        return "android.intent.action.MY_PACKAGE_REPLACED".equals(action)
                && sealedMode
                && sealedValid
                && relayEnabled
                && hasValidRelayConfig(wsUrl, secretHex);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        String action = intent.getAction();
        if (!ACTION_MY_PACKAGE_REPLACED.equals(action)) {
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
                cfg.relayEnabled(),
                cfg.wsUrl(),
                cfg.secretHex())) {
            return;
        }
        Intent svc = new Intent(context, ChaosRelayService.class)
                .setAction(ChaosRelayService.ACTION_START);
        try {
            context.startForegroundService(svc);
        } catch (RuntimeException exc) {
            Log.w(TAG, "MY_PACKAGE_REPLACED relay restart skipped: " + exc.getClass().getSimpleName());
        }
    }
}
