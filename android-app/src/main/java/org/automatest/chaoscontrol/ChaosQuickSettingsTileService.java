package org.automatest.chaoscontrol;

import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/**
 * Non-exported Quick Settings tile letting the owner pause or resume ChaosControl automation.
 */
public final class ChaosQuickSettingsTileService extends TileService {

    @Override
    public void onStartListening() {
        super.onStartListening();
        updateTileState();
    }

    @Override
    public void onClick() {
        super.onClick();
        ChaosConfigStore cfg = ChaosConfigStore.get(this);
        boolean nextPaused = !cfg.isPaused();
        cfg.setPaused(nextPaused);
        if (nextPaused) {
            ShizukuBridgeManager mgr = ShizukuBridgeManager.get(this);
            mgr.onUserStopGuide();
            mgr.appendLog("Owner paused automation via Quick Settings tile.");
        } else {
            ShizukuBridgeManager.get(this).appendLog("Owner resumed automation via Quick Settings tile.");
        }
        updateTileState();
    }

    private void updateTileState() {
        Tile tile = getQsTile();
        if (tile == null) {
            return;
        }
        boolean paused = ChaosConfigStore.get(this).isPaused();
        tile.setState(paused ? Tile.STATE_INACTIVE : Tile.STATE_ACTIVE);
        tile.setLabel(paused ? "ChaosControl Paused" : "ChaosControl Active");
        tile.updateTile();
    }
}
