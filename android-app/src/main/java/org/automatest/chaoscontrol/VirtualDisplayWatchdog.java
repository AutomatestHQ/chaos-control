package org.automatest.chaoscontrol;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;

/**
 * Detached client-death watchdog for off-screen VirtualDisplays (#150, Android-Dex #220).
 *
 * <p>The Shizuku user service outlives the app process. If the app is SIGKILLed mid-batch, the
 * service would keep its {@code chaos-vd-*} displays and the modified IME policy forever. The
 * watchdog tracks the client pid sent with each request; when the client is gone (probe says
 * dead) it runs the cleanup exactly once: restore the IME policy, then release every display.
 * Startup sweeps report {@code chaos-vd-*} displays this instance does not own.
 */
public final class VirtualDisplayWatchdog {
    public static final String NAME_PREFIX = "chaos-vd-";

    /** Liveness seam: {@code Os.kill(pid, 0)} on device, a fake in tests. */
    public interface ProcessProbe {
        boolean alive(int pid);
    }

    /** Minimal display descriptor (id + name) from {@code DisplayManager.getDisplays()}. */
    public static final class DisplayInfo {
        public final int id;
        public final String name;

        public DisplayInfo(int id, String name) {
            this.id = id;
            this.name = name == null ? "" : name;
        }
    }

    private final ProcessProbe probe;
    private final Runnable restoreImePolicy;
    private final Runnable releaseDisplays;
    private final AtomicBoolean cleaned = new AtomicBoolean(false);
    private volatile int clientPid = -1;
    private volatile int reapCount = 0;

    public VirtualDisplayWatchdog(ProcessProbe probe, Runnable restoreImePolicy, Runnable releaseDisplays) {
        this.probe = probe;
        this.restoreImePolicy = restoreImePolicy;
        this.releaseDisplays = releaseDisplays;
    }

    public static String displayName(String suffix) {
        String clean = suffix == null ? "bg" : suffix.replaceAll("[^A-Za-z0-9_-]", "");
        return NAME_PREFIX + (clean.isEmpty() ? "bg" : clean);
    }

    public static boolean isOurs(String name) {
        return name != null && name.startsWith(NAME_PREFIX);
    }

    /** Displays named {@code chaos-vd-*} that this instance does not own (leaked by a dead peer). */
    public static List<Integer> orphanSweep(Collection<DisplayInfo> displays, Set<Integer> owned) {
        List<Integer> out = new ArrayList<>();
        if (displays == null) {
            return out;
        }
        for (DisplayInfo d : displays) {
            if (d != null && isOurs(d.name) && (owned == null || !owned.contains(d.id))) {
                out.add(d.id);
            }
        }
        return out;
    }

    /** Register the requesting client; a new live client re-arms cleanup. */
    public void noteClient(int pid) {
        if (pid <= 0) {
            return;
        }
        clientPid = pid;
        cleaned.set(false);
    }

    public int clientPid() {
        return clientPid;
    }

    public int reapCount() {
        return reapCount;
    }

    /** One watchdog tick: returns true when the client died and cleanup ran on this tick. */
    public boolean tick(boolean hasDisplays) {
        int pid = clientPid;
        if (pid <= 0 || !hasDisplays) {
            return false;
        }
        if (probe.alive(pid)) {
            return false;
        }
        return onClientEof();
    }

    /** Idempotent cleanup; IME restore runs before display release and never blocks release. */
    public boolean onClientEof() {
        if (!cleaned.compareAndSet(false, true)) {
            return false;
        }
        try {
            restoreImePolicy.run();
        } catch (Throwable ignored) {
            // Release must still happen.
        } finally {
            try {
                releaseDisplays.run();
            } finally {
                clientPid = -1;
                reapCount++;
            }
        }
        return true;
    }

    /**
     * Thread-safe state tracker for VirtualDisplay idle rollover & stale display_id handling (#290).
     * Pure-JDK-17 so it compiles and tests identically without Android framework stubs.
     */
    public static final class RolloverTracker {
        public enum Decision {
            ALLOW,
            AUTO_RELAUNCH,
            EXPIRED_RELAUNCH_REQUIRED
        }

        public static final class Evaluation {
            public final Decision decision;
            public final int expiredDisplayId;
            public final String lastPackage;

            public Evaluation(Decision decision, int expiredDisplayId, String lastPackage) {
                this.decision = decision;
                this.expiredDisplayId = expiredDisplayId;
                this.lastPackage = lastPackage == null ? "" : lastPackage;
            }
        }

        private static final Set<String> LIFECYCLE_OR_META_CMDS = Collections.unmodifiableSet(
                new HashSet<>(Arrays.asList(
                        "ping", "start_bg", "create", "stop_bg", "release",
                        "session.open", "session.close",
                        "device.capabilities", "device.guide", "fetch_chunk",
                        "launch", "app.launch", "clipboard.set",
                        "internal.wake_display_panel", "internal.sleep_display_panel"
                ))
        );

        private final Object lock = new Object();
        private String lastLaunchedTarget = "";
        private int lastLaunchedDisplayId = -1;
        private int lastExpiredDisplayId = -1;
        private boolean idleExpired = false;

        public void onBackgroundLaunched(int displayId, String target) {
            if (displayId <= 0) {
                return;
            }
            synchronized (lock) {
                if (target != null && !target.trim().isEmpty()) {
                    this.lastLaunchedTarget = target.trim();
                }
                this.lastLaunchedDisplayId = displayId;
                this.lastExpiredDisplayId = -1;
                this.idleExpired = false;
            }
        }

        public void onBackgroundDeeplinked(int displayId, String target) {
            if (displayId <= 0) {
                return;
            }
            synchronized (lock) {
                this.lastLaunchedTarget = (target != null && !target.trim().isEmpty()) ? target.trim() : "";
                this.lastLaunchedDisplayId = displayId;
                this.lastExpiredDisplayId = -1;
                this.idleExpired = false;
            }
        }

        public void onDisplayCreated(int displayId) {
            if (displayId <= 0) {
                return;
            }
            synchronized (lock) {
                this.lastExpiredDisplayId = -1;
                this.idleExpired = false;
            }
        }

        public void onIdleExpired(int expiredDisplayId) {
            synchronized (lock) {
                this.idleExpired = true;
                this.lastLaunchedDisplayId = -1;
                if (expiredDisplayId > 0) {
                    this.lastExpiredDisplayId = expiredDisplayId;
                }
            }
        }

        public void onExplicitStop() {
            synchronized (lock) {
                this.lastLaunchedTarget = "";
                this.lastLaunchedDisplayId = -1;
                this.lastExpiredDisplayId = -1;
                this.idleExpired = false;
            }
        }

        public boolean hasLaunchedOnDisplay(int displayId) {
            if (displayId <= 0) {
                return false;
            }
            synchronized (lock) {
                return !idleExpired && lastLaunchedDisplayId == displayId;
            }
        }

        public String lastLaunchedTarget() {
            synchronized (lock) {
                return lastLaunchedTarget;
            }
        }

        public int lastExpiredDisplayId() {
            synchronized (lock) {
                return lastExpiredDisplayId;
            }
        }

        public boolean isIdleExpired() {
            synchronized (lock) {
                return idleExpired;
            }
        }

        public Evaluation evaluateBackgroundAccess(
                String cmd,
                int requestedDisplayId,
                boolean requestedDisplayExists,
                boolean hasAnyActiveBgDisplay,
                boolean autoRelaunch,
                boolean lastTargetBlockedByOwner
        ) {
            if (requestedDisplayId == 0) {
                return new Evaluation(Decision.ALLOW, -1, "");
            }
            String normCmd = cmd == null ? "" : cmd.trim().toLowerCase(Locale.ROOT);
            if (LIFECYCLE_OR_META_CMDS.contains(normCmd)) {
                return new Evaluation(Decision.ALLOW, -1, "");
            }
            synchronized (lock) {
                boolean staleExplicit = requestedDisplayId > 0 && !requestedDisplayExists;
                boolean reapedNoDisplay = idleExpired && !hasAnyActiveBgDisplay;
                if (!staleExplicit && !reapedNoDisplay) {
                    return new Evaluation(Decision.ALLOW, -1, lastLaunchedTarget);
                }
                int expId = staleExplicit ? requestedDisplayId : lastExpiredDisplayId;
                if (!hasAnyActiveBgDisplay && autoRelaunch
                        && !lastLaunchedTarget.isEmpty() && !lastTargetBlockedByOwner) {
                    return new Evaluation(Decision.AUTO_RELAUNCH, expId, lastLaunchedTarget);
                }
                return new Evaluation(Decision.EXPIRED_RELAUNCH_REQUIRED, expId, lastLaunchedTarget);
            }
        }

        private static final Pattern ANSI_ESC_RE = Pattern.compile(
                "\\u001B\\][^\\u0007\\u001B]*(?:\\u0007|\\u001B\\\\)"
                        + "|\\u001B[PX^_][^\\u001B]*\\u001B\\\\"
                        + "|(?:\\u001B\\[|\\u009B)[0-?]*[ -/]*[@-~]"
                        + "|\\u001B[@-Z\\\\-_]"
        );

        private static String sanitizeDiagnosticText(String raw, int maxCodePoints) {
            if (raw == null || maxCodePoints <= 0) {
                return "";
            }
            // Strip ANSI OSC/DCS/SOS/PM/APC/CSI/C1/2-byte ESC sequences before char scrubbing.
            String noAnsi = ANSI_ESC_RE.matcher(raw).replaceAll("");
            StringBuilder out = new StringBuilder();
            int count = 0;
            int idx = 0;
            int len = noAnsi.length();
            boolean prevSpace = false;
            while (idx < len && count < maxCodePoints) {
                int cp = noAnsi.codePointAt(idx);
                idx += Character.charCount(cp);
                int type = Character.getType(cp);
                if (Character.isISOControl(cp)
                        || type == Character.LINE_SEPARATOR
                        || type == Character.PARAGRAPH_SEPARATOR) {
                    if (!prevSpace && count > 0) {
                        out.append(' ');
                        count++;
                        prevSpace = true;
                    }
                } else if (type == Character.FORMAT || type == Character.SURROGATE) {
                    continue;
                } else {
                    out.appendCodePoint(cp);
                    count++;
                    prevSpace = Character.isWhitespace(cp);
                }
            }
            String clean = out.toString().trim();
            while (clean.endsWith(".")) {
                clean = clean.substring(0, clean.length() - 1).trim();
            }
            return clean;
        }

        public static String formatRecoveryMessage(
                int expiredDisplayId,
                String safeLastPackage,
                boolean autoRelaunchAttempted,
                boolean hasActiveSiblingDisplay,
                String causeDetail
        ) {
            String dispSuffix = expiredDisplayId > 0 ? " " + expiredDisplayId : "";
            String cleanPkg = sanitizeDiagnosticText(safeLastPackage, 160);
            String pkgHint = cleanPkg.isEmpty() ? "" : " for '" + cleanPkg + "'";
            StringBuilder msg = new StringBuilder();
            if (hasActiveSiblingDisplay) {
                msg.append("Requested background display").append(dispSuffix)
                        .append(" is missing or expired (another background display is active; refusing auto_relaunch)");
            } else if (autoRelaunchAttempted) {
                msg.append("Background display").append(dispSuffix)
                        .append(" expired and auto_relaunch failed");
            } else {
                msg.append("Background display").append(dispSuffix)
                        .append(" expired or is missing");
            }
            String cleanCause = sanitizeDiagnosticText(causeDetail, 200);
            if (!cleanCause.isEmpty()) {
                msg.append(" (").append(cleanCause).append(")");
            }
            if (hasActiveSiblingDisplay) {
                msg.append(". Recovery: re-launch with cmd='launch'").append(pkgHint)
                        .append(" or pass the active display_id.");
            } else if (autoRelaunchAttempted) {
                msg.append(". Recovery: re-launch explicitly with cmd='launch'").append(pkgHint)
                        .append(" (ensure the target is not blocked by owner policy or already foreground on display 0).");
            } else if (!cleanPkg.isEmpty()) {
                msg.append(". Recovery: re-launch with cmd='launch'").append(pkgHint)
                        .append(" or retry with auto_relaunch=true (outside Phase 0 INVESTIGATE).");
            } else {
                msg.append(". Recovery: re-launch with cmd='launch' first.");
            }
            return msg.toString();
        }
    }
}
