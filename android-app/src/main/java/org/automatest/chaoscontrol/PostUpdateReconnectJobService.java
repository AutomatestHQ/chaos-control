package org.automatest.chaoscontrol;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.content.Intent;
import android.util.Log;

/**
 * Zero-dependency JobScheduler reconnect nudge scheduled when Android 15+ / One UI FGS
 * restrictions block ChaosRelayService startup immediately after MY_PACKAGE_REPLACED (#432).
 */
public final class PostUpdateReconnectJobService extends JobService {
    private static final String TAG = "ChaosControl";

    @Override
    public boolean onStartJob(JobParameters params) {
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        boolean sealedValid = PackageReplacedReceiver.isSealedRuntimeValid();
        if (!PackageReplacedReceiver.shouldRestartRelay(
                PackageReplacedReceiver.ACTION_MY_PACKAGE_REPLACED,
                SealedConfig.SEALED_MODE,
                sealedValid,
                cfg.isRelayEnabled(),
                cfg.wsUrl(),
                cfg.tunnelWsUrl(),
                cfg.lanWsUrl(),
                cfg.ccb1Beacon(),
                cfg.secretHex())) {
            ChaosRelayService.clearPostUpdateRecovery(this);
            return false;
        }
        Intent svc = new Intent(this, ChaosRelayService.class)
                .setAction(ChaosRelayService.ACTION_START);
        try {
            startForegroundService(svc);
            ChaosRelayService.clearPostUpdateRecovery(this);
        } catch (RuntimeException exc) {
            Log.w(TAG, "Post-update reconnect job still FGS-restricted: " + exc.getClass().getSimpleName());
            ChaosRelayService.postRecoveryNotificationOnly(this, PackageReplacedReceiver.ACTION_MY_PACKAGE_REPLACED);
        }
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return false;
    }
}
