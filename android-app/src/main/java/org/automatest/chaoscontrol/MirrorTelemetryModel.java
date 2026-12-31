package org.automatest.chaoscontrol;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Locale;

/**
 * Pure-JDK-17 honest telemetry, stall watchdog, single-source error-surface arbitration,
 * and platform-adaptive 5-item action rail contract for {@link LiveScreenMirrorActivity} (#404).
 *
 * <p>Zero Android runtime imports so unit tests compile and execute directly under JDK 17.
 */
final class MirrorTelemetryModel {
    static final long FPS_WINDOW_MS = 1_000L;
    static final long FRAME_STALL_TIMEOUT_MS = 3_000L;
    static final long MAX_PLAUSIBLE_RTT_MS = 9_999L;
    static final float STALE_CANVAS_ALPHA = 0.45f;

    enum StatusState {
        CONNECTING,
        LIVE,
        IDLE,
        PROTECTED,
        ERROR,
        OFFLINE
    }

    enum ErrorSurface {
        NONE,
        CENTER_OVERLAY,
        STALE_FRAME_TOAST
    }

    enum PlatformFamily {
        ANDROID,
        IOS,
        DESKTOP
    }

    static final class ErrorPresentation {
        final ErrorSurface surface;
        final boolean showOverlayRetry;
        final boolean dimCanvasAndBlockTouch;

        ErrorPresentation(ErrorSurface surface, boolean showOverlayRetry, boolean dimCanvasAndBlockTouch) {
            this.surface = surface;
            this.showOverlayRetry = showOverlayRetry;
            this.dimCanvasAndBlockTouch = dimCanvasAndBlockTouch;
        }
    }

    private final Deque<Long> decodedFrameTimestampsMs = new ArrayDeque<>();
    private long lastDecodedFrameMs = -1L;
    private long measuredEchoRttMs = -1L;
    private StatusState statusState = StatusState.CONNECTING;

    synchronized void recordDecodedFrame(long monotonicNowMs) {
        if (monotonicNowMs < 0L) {
            return;
        }
        pruneWindowLocked(monotonicNowMs);
        decodedFrameTimestampsMs.addLast(monotonicNowMs);
        lastDecodedFrameMs = monotonicNowMs;
        statusState = StatusState.LIVE;
    }

    synchronized void recordEchoRttMs(long rttMs) {
        if (rttMs < 0L) {
            return;
        }
        measuredEchoRttMs = Math.min(MAX_PLAUSIBLE_RTT_MS, rttMs);
    }

    synchronized void clearEchoRtt() {
        measuredEchoRttMs = -1L;
    }

    synchronized void setStatusState(StatusState state) {
        if (state == null) {
            return;
        }
        statusState = state;
        if (state == StatusState.ERROR || state == StatusState.OFFLINE
                || state == StatusState.PROTECTED || state == StatusState.IDLE
                || state == StatusState.CONNECTING) {
            decodedFrameTimestampsMs.clear();
        }
    }

    synchronized StatusState statusState() {
        return statusState;
    }

    synchronized void resetForReconnect() {
        decodedFrameTimestampsMs.clear();
        lastDecodedFrameMs = -1L;
        measuredEchoRttMs = -1L;
        statusState = StatusState.CONNECTING;
    }

    synchronized int measuredFps(long monotonicNowMs) {
        if (statusState != StatusState.LIVE) {
            return 0;
        }
        if (lastDecodedFrameMs < 0L || (monotonicNowMs - lastDecodedFrameMs) >= FRAME_STALL_TIMEOUT_MS) {
            decodedFrameTimestampsMs.clear();
            return 0;
        }
        pruneWindowLocked(monotonicNowMs);
        return decodedFrameTimestampsMs.size();
    }

    synchronized boolean isFrameStalled(long monotonicNowMs) {
        return statusState == StatusState.LIVE
                && lastDecodedFrameMs >= 0L
                && (monotonicNowMs - lastDecodedFrameMs) >= FRAME_STALL_TIMEOUT_MS;
    }

    synchronized String formatRttLabel() {
        if (measuredEchoRttMs < 0L) {
            return "--";
        }
        if (measuredEchoRttMs == 0L) {
            return "<1ms";
        }
        return measuredEchoRttMs + "ms";
    }

    synchronized String formatTelemetryPill(long monotonicNowMs, String transportLabel) {
        String tr = (transportLabel == null || transportLabel.trim().isEmpty()) ? "WSS" : transportLabel.trim();
        int fps = measuredFps(monotonicNowMs);
        return String.format(Locale.US, "%d fps • %s • %s", fps, tr, formatRttLabel());
    }

    private void pruneWindowLocked(long monotonicNowMs) {
        long cutoff = monotonicNowMs - FPS_WINDOW_MS;
        while (!decodedFrameTimestampsMs.isEmpty() && decodedFrameTimestampsMs.peekFirst() < cutoff) {
            decodedFrameTimestampsMs.removeFirst();
        }
    }

    /**
     * Single Source of Error Truth (#404):
     * - When no frame has rendered yet (`hasRenderedFrame == false`): show ONLY center overlay,
     *   hiding Retry while `CONNECTING` and showing Retry on `ERROR`/`OFFLINE`/`IDLE`.
     * - When a stale frame is on screen (`hasRenderedFrame == true`) and state is `ERROR`/`OFFLINE`:
     *   dim canvas to 0.45 alpha, block touch input, and show ONLY the bottom toast banner.
     * - When `LIVE`: show neither error surface and accept touch input.
     */
    static ErrorPresentation resolveErrorPresentation(StatusState state, boolean hasRenderedFrame) {
        if (state == null || state == StatusState.LIVE) {
            return new ErrorPresentation(ErrorSurface.NONE, false, false);
        }
        if (state == StatusState.PROTECTED) {
            return new ErrorPresentation(ErrorSurface.CENTER_OVERLAY, false, true);
        }
        if (state == StatusState.CONNECTING) {
            if (!hasRenderedFrame) {
                return new ErrorPresentation(ErrorSurface.CENTER_OVERLAY, false, true);
            }
            // Keep stale frozen frame dimmed & non-interactive with a calm "Reconnecting..." banner.
            return new ErrorPresentation(ErrorSurface.STALE_FRAME_TOAST, false, true);
        }
        if (state == StatusState.IDLE && hasRenderedFrame) {
            // Valid frame is already on screen; link is simply idle waiting for changes.
            return new ErrorPresentation(ErrorSurface.NONE, false, false);
        }
        if (!hasRenderedFrame) {
            return new ErrorPresentation(ErrorSurface.CENTER_OVERLAY, true, true);
        }
        return new ErrorPresentation(ErrorSurface.STALE_FRAME_TOAST, false, true);
    }

    static PlatformFamily classifyPlatform(String rawPlatform) {
        if (rawPlatform == null) {
            return PlatformFamily.DESKTOP;
        }
        String norm = rawPlatform.trim().toLowerCase(Locale.ROOT);
        // Check iOS tokens BEFORE "phone" so "iphone" is never misclassified as ANDROID.
        if (norm.contains("ios") || norm.contains("iphone") || norm.contains("ipad")) {
            return PlatformFamily.IOS;
        }
        if (norm.contains("android") || norm.contains("mobile") || norm.contains("phone")) {
            return PlatformFamily.ANDROID;
        }
        return PlatformFamily.DESKTOP;
    }

    static List<String> primaryRailSlots(PlatformFamily family) {
        if (family == PlatformFamily.ANDROID) {
            return Collections.unmodifiableList(Arrays.asList(
                    "mode", "keyboard", "files", "nav", "more"));
        }
        if (family == PlatformFamily.IOS) {
            return Collections.unmodifiableList(Arrays.asList(
                    "mode", "keyboard", "files", "info", "more"));
        }
        return Collections.unmodifiableList(Arrays.asList(
                "mode", "keyboard", "files", "display", "more"));
    }

    static List<String> moreSheetActions(PlatformFamily family) {
        if (family == PlatformFamily.ANDROID) {
            return Collections.unmodifiableList(Arrays.asList(
                    "Display: Main / Background",
                    "Wake / Power",
                    "Volume Up",
                    "Volume Down",
                    "Notifications",
                    "Screenshot",
                    "Clipboard Sync",
                    "Trackpad & Cursor Settings",
                    "Session Telemetry",
                    "Disconnect"));
        }
        if (family == PlatformFamily.IOS) {
            return Collections.unmodifiableList(Arrays.asList(
                    "Clipboard Sync",
                    "Screenshot",
                    "Quality & FPS Profile",
                    "Trackpad & Cursor Settings",
                    "Session Telemetry",
                    "Disconnect"));
        }
        return Collections.unmodifiableList(Arrays.asList(
                "Clipboard Sync",
                "Right Click",
                "Middle Click",
                "Send Ctrl+Alt+Del",
                "Send Alt+Tab",
                "Lock Screen (Super+L)",
                "Screenshot / Re-keyframe",
                "Quality & FPS Profile",
                "Trackpad & Cursor Settings",
                "Session Telemetry",
                "Disconnect"));
    }

    /**
     * Plain-English status line (never leaks internal protocol enum strings like
     * `STREAMING_ZERO_BFRAME` or `epoch N`).
     */
    static String humanStatusSummary(StatusState state, String peerName, boolean trackpadMode) {
        String peer = (peerName == null || peerName.trim().isEmpty()) ? "remote device" : peerName.trim();
        if (state == null) {
            return "Connecting to " + peer + "...";
        }
        switch (state) {
            case LIVE:
                return trackpadMode
                        ? ("Live • " + peer + " • Trackpad active")
                        : ("Live • " + peer + " • Direct touch");
            case IDLE:
                return "Idle • Waiting for screen updates from " + peer;
            case PROTECTED:
                return "Protected window • Screen hidden for privacy";
            case OFFLINE:
                return "Offline • " + peer + " is currently unreachable";
            case ERROR:
                return "Connection interrupted • Tap Retry";
            case CONNECTING:
            default:
                return "Connecting E2EE stream to " + peer + "...";
        }
    }
}
