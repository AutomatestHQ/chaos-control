package org.automatest.chaoscontrol;

import java.util.List;
import java.util.Locale;

/**
 * Pure-JDK-17 Caliber v2.1 model & ADR-003/ADR-007 policy validator for the Chaos VR Dad Co-Pilot
 * control card rendered in Chaos Control when a paired Chaos VR peer is present in the fleet snapshot.
 *
 * <p>Zero {@code android.*} imports so this class compiles and executes cleanly under pure JDK 17
 * ({@code javac --release 17}) and inside Android API 31-35+ APKs.
 */
public final class VrCopilotCardModel {
    public static final int MAX_APPROVALS = 1;
    public static final int MID_RUN_APPROVALS_ALLOWED = 0;
    public static final int POST_RUN_APPROVALS_ALLOWED = 0;

    public static final double AUDIO_CAP_MIN_DBA = 50.0d;
    public static final double AUDIO_CAP_MAX_DBA = 82.0d;
    public static final int DEFAULT_SESSION_CAP_MIN = 30;
    public static final int REST_SANCTUARY_DEFAULT_S = 20;

    // Caliber v2.1 UI/UX token & geometry invariants (Issue #384, 0% legacy sapphire).
    public static final int DARK_PAGE_BG_ARGB = 0xFF0F172A;
    public static final int DARK_CARD_BG_ARGB = 0xFF162033;
    public static final int DARK_FOCUS_BORDER_ARGB = 0xFF64748B;
    public static final int LIGHT_PAGE_BG_ARGB = 0xFFFFFFFF;
    public static final int LIGHT_CARD_BG_ARGB = 0xFFF8FAFC;
    public static final int LIGHT_FOCUS_BORDER_ARGB = 0xFF526378;
    public static final int STATUS_DOT_DP = 6;
    public static final int CLOSE_BUTTON_MIN_DP = 48;
    public static final int MAX_PRIMARY_CTAS = 1;

    public static final String CMD_STATUS = "vr.copilot.status";
    public static final String CMD_PAUSE = "vr.copilot.pause";
    public static final String CMD_REST_SANCTUARY = "vr.copilot.rest_sanctuary";

    public static boolean isAllowedCommand(String cmd) {
        return CMD_STATUS.equals(cmd)
                || CMD_PAUSE.equals(cmd)
                || CMD_REST_SANCTUARY.equals(cmd);
    }

    public enum StatusTone {
        OK,
        WARN,
        ALERT
    }

    public static final class TelemetrySnapshot {
        public final int sessionDurationSeconds;
        public final int sessionCapMinutes;
        public final double audioDba;
        public final double audioCapDba;
        public final boolean paused;
        public final String restMode;
        public final int restRemainingSeconds;

        public TelemetrySnapshot(
                int sessionDurationSeconds,
                int sessionCapMinutes,
                double audioDba,
                double audioCapDba,
                boolean paused,
                String restMode,
                int restRemainingSeconds
        ) {
            this.sessionDurationSeconds = Math.max(0, sessionDurationSeconds);
            this.sessionCapMinutes = clampSessionCap(sessionCapMinutes);
            double clampedCap = clampFinite(audioCapDba, AUDIO_CAP_MIN_DBA, AUDIO_CAP_MAX_DBA, AUDIO_CAP_MAX_DBA);
            this.audioCapDba = clampedCap;
            this.audioDba = clampFinite(audioDba, 0.0d, clampedCap, 0.0d);
            this.paused = paused;
            this.restMode = normalizeRestMode(restMode);
            this.restRemainingSeconds = Math.max(0, Math.min(60, restRemainingSeconds));
        }

        public double audioHeadroomDba() {
            double raw = audioCapDba - audioDba;
            return raw < 0.0d ? 0.0d : Math.round(raw * 100.0d) / 100.0d;
        }

        public boolean isWithinAcousticSafetyCap() {
            return audioDba <= AUDIO_CAP_MAX_DBA && audioCapDba <= AUDIO_CAP_MAX_DBA;
        }
    }

    public static final class CardPresentation {
        public final String peerDeviceId;
        public final String peerNickname;
        public final boolean peerOnline;
        public final boolean visible;
        public final StatusTone statusTone;
        public final String statusLabel;
        public final String sessionDurationText;
        public final String audioHeadroomText;
        public final String primaryCtaLabel;
        public final String primaryCommand;
        public final boolean primaryTargetPaused;
        public final String secondaryCtaLabel;
        public final String secondaryCommand;
        public final int statusDotDp;
        public final int closeButtonMinDp;
        public final int primaryCtaCount;

        CardPresentation(
                String peerDeviceId,
                String peerNickname,
                boolean peerOnline,
                boolean visible,
                StatusTone statusTone,
                String statusLabel,
                String sessionDurationText,
                String audioHeadroomText,
                String primaryCtaLabel,
                String primaryCommand,
                boolean primaryTargetPaused,
                String secondaryCtaLabel,
                String secondaryCommand
        ) {
            this.peerDeviceId = peerDeviceId;
            this.peerNickname = peerNickname;
            this.peerOnline = peerOnline;
            this.visible = visible;
            this.statusTone = statusTone;
            this.statusLabel = statusLabel;
            this.sessionDurationText = sessionDurationText;
            this.audioHeadroomText = audioHeadroomText;
            this.primaryCtaLabel = primaryCtaLabel;
            this.primaryCommand = primaryCommand;
            this.primaryTargetPaused = primaryTargetPaused;
            this.secondaryCtaLabel = secondaryCtaLabel;
            this.secondaryCommand = secondaryCommand;
            this.statusDotDp = STATUS_DOT_DP;
            this.closeButtonMinDp = CLOSE_BUTTON_MIN_DP;
            this.primaryCtaCount = MAX_PRIMARY_CTAS;
        }
    }

    private VrCopilotCardModel() {
    }

    private static int clampSessionCap(int minutes) {
        if (minutes == 20 || minutes == 30 || minutes == 40) {
            return minutes;
        }
        return DEFAULT_SESSION_CAP_MIN;
    }

    private static double clampFinite(double val, double min, double max, double fallback) {
        if (!Double.isFinite(val)) {
            return fallback;
        }
        if (val < min) {
            return min;
        }
        if (val > max) {
            return max;
        }
        return Math.round(val * 100.0d) / 100.0d;
    }

    private static String normalizeRestMode(String raw) {
        if (raw == null) {
            return "ACTIVE";
        }
        String norm = raw.trim().toUpperCase(Locale.ROOT);
        if ("REST_BREAK_20S".equals(norm) || "SESSION_CAP_REACHED".equals(norm)) {
            return norm;
        }
        return "ACTIVE";
    }

    public static boolean isVrPeer(ConnectionSnapshot.PeerView peer) {
        if (peer == null || peer.isSelf) {
            return false;
        }
        String slot = peer.slot == null ? "" : peer.slot.trim().toLowerCase(Locale.ROOT);
        String plat = peer.platform == null ? "" : peer.platform.trim().toLowerCase(Locale.ROOT);
        String devId = peer.deviceId == null ? "" : peer.deviceId.trim().toLowerCase(Locale.ROOT);
        String nick = peer.nickname == null ? "" : peer.nickname.trim().toLowerCase(Locale.ROOT);
        return "vr".equals(slot)
                || "chaos_vr".equals(slot)
                || "headset".equals(slot)
                || "android_vr".equals(plat)
                || "vr".equals(plat)
                || plat.contains("chaos_vr")
                || plat.contains("cardboard")
                || devId.startsWith("dev-vr-")
                || devId.startsWith("vr-")
                || nick.startsWith("chaos-vr")
                || nick.startsWith("vr-")
                || nick.equals("vr");
    }

    public static ConnectionSnapshot.PeerView findPairedVrPeer(List<ConnectionSnapshot.PeerView> remotePeers) {
        if (remotePeers == null || remotePeers.isEmpty()) {
            return null;
        }
        ConnectionSnapshot.PeerView fallback = null;
        for (ConnectionSnapshot.PeerView pv : remotePeers) {
            if (!isVrPeer(pv)) {
                continue;
            }
            if (pv.isLiveOnline()) {
                return pv;
            }
            if (fallback == null) {
                fallback = pv;
            }
        }
        return fallback;
    }

    public static String formatDuration(int seconds, int capMinutes) {
        int safeSec = Math.max(0, seconds);
        int mins = safeSec / 60;
        int remSec = safeSec % 60;
        return String.format(Locale.US, "%dm %02ds / %dm cap", mins, remSec, clampSessionCap(capMinutes));
    }

    public static String formatAudioHeadroom(double audioDba, double audioCapDba) {
        double cap = clampFinite(audioCapDba, AUDIO_CAP_MIN_DBA, AUDIO_CAP_MAX_DBA, AUDIO_CAP_MAX_DBA);
        double cur = clampFinite(audioDba, 0.0d, cap, 0.0d);
        double headroom = Math.max(0.0d, cap - cur);
        return String.format(Locale.US, "%.1f / %.1f dBA (%.1f dBA headroom)", cur, cap, headroom);
    }

    public static CardPresentation buildPresentation(
            ConnectionSnapshot.PeerView vrPeer,
            TelemetrySnapshot telemetry,
            boolean relayConnected,
            String dismissedPeerId
    ) {
        if (vrPeer == null) {
            return null;
        }
        String normId = vrPeer.normalizedDeviceId();
        boolean dismissed = dismissedPeerId != null
                && !dismissedPeerId.isEmpty()
                && dismissedPeerId.equalsIgnoreCase(normId);
        TelemetrySnapshot snap = telemetry != null
                ? telemetry
                : new TelemetrySnapshot(0, DEFAULT_SESSION_CAP_MIN, 0.0d, AUDIO_CAP_MAX_DBA, false, "ACTIVE", 0);
        boolean liveOnline = relayConnected && vrPeer.isLiveOnline();

        StatusTone tone;
        String statusLabel;
        if (!liveOnline) {
            tone = StatusTone.ALERT;
            statusLabel = "OFFLINE";
        } else if ("REST_BREAK_20S".equals(snap.restMode)) {
            tone = StatusTone.WARN;
            statusLabel = snap.restRemainingSeconds > 0
                    ? ("REST " + snap.restRemainingSeconds + "s")
                    : "REST SANCTUARY";
        } else if ("SESSION_CAP_REACHED".equals(snap.restMode)) {
            tone = StatusTone.ALERT;
            statusLabel = "SESSION CAP";
        } else if (snap.paused) {
            tone = StatusTone.WARN;
            statusLabel = "PAUSED";
        } else {
            tone = StatusTone.OK;
            statusLabel = "SAFE ACTIVE";
        }

        String nick = (vrPeer.nickname == null || vrPeer.nickname.trim().isEmpty())
                ? vrPeer.deviceId
                : vrPeer.nickname.trim();
        boolean targetPaused = !snap.paused;
        String primaryLabel = snap.paused ? "Resume VR" : "Pause VR";

        return new CardPresentation(
                vrPeer.deviceId,
                nick,
                liveOnline,
                !dismissed,
                tone,
                statusLabel,
                "Session: " + formatDuration(snap.sessionDurationSeconds, snap.sessionCapMinutes),
                "Audio: " + formatAudioHeadroom(snap.audioDba, snap.audioCapDba),
                primaryLabel,
                CMD_PAUSE,
                targetPaused,
                "20-20-20 Rest Sanctuary",
                CMD_REST_SANCTUARY
        );
    }
}
