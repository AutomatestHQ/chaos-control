package org.automatest.chaoscontrol;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * Pure-JDK-17 compact accessibility tree helpers for ChaosControl.
 * Zero android.* or org.json.* dependencies for direct JDK 17 compilation and testing.
 */
final class AndroidTreeCompact {
    static final long FIRST_CHANGE_MS = 600L;
    static final long QUIET_MS = 250L;
    static final long CAP_MS = 2500L;
    static final long LEASH_STUCK_MS = 1500L;
    static final String STARTING_REVEAL_MARKER = "starting_reveal";
    static final String ANIMATION_LEASH_STUCK = "ANIMATION_LEASH_STUCK";
    static final double DEFAULT_OCCLUSION_THRESHOLD = 0.95;
    static final int MAX_OCCLUDERS = 64;
    static final String WINDOW_OCCLUDER_CLASS = "__window_occluder__";

    static final int CHECKED_STATE_FALSE = 0;
    static final int CHECKED_STATE_TRUE = 1;
    static final int CHECKED_STATE_PARTIAL = 2;

    private AndroidTreeCompact() {
    }

    static final class NodeSnapshot {
        final String pkg;
        final String cls;
        final String id;
        final String text;
        final String desc;
        final String hint;
        final int left;
        final int top;
        final int right;
        final int bottom;
        final List<String> flags;
        final boolean selected;
        final String checkedState;
        final boolean opaque;
        final int zOrder;

        NodeSnapshot(
                String pkg,
                String cls,
                String id,
                String text,
                String desc,
                String hint,
                int left,
                int top,
                int right,
                int bottom,
                List<String> flags,
                boolean selected,
                String checkedState,
                boolean opaque,
                int zOrder
        ) {
            this.pkg = safe(pkg);
            this.cls = safe(cls);
            this.id = safe(id);
            this.text = safe(text);
            this.desc = safe(desc);
            this.hint = safe(hint);
            this.left = left;
            this.top = top;
            this.right = right;
            this.bottom = bottom;
            this.flags = flags == null
                    ? Collections.emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(flags));
            this.selected = selected;
            this.checkedState = normalizeCheckedState(checkedState);
            this.opaque = opaque;
            this.zOrder = zOrder;
        }

        long area() {
            long w = (long) right - (long) left;
            long h = (long) bottom - (long) top;
            if (w <= 0L || h <= 0L) {
                return 0L;
            }
            if (h > Long.MAX_VALUE / w) {
                return Long.MAX_VALUE;
            }
            return w * h;
        }

        double areaDouble() {
            double w = (double) ((long) right - (long) left);
            double h = (double) ((long) bottom - (long) top);
            if (w <= 0.0 || h <= 0.0) {
                return 0.0;
            }
            return w * h;
        }

        private String signatureRecord() {
            List<String> sortedFlags = new ArrayList<>(flags);
            Collections.sort(sortedFlags);
            StringBuilder sb = new StringBuilder();
            appendLenField(sb, pkg);
            appendLenField(sb, cls);
            appendLenField(sb, id);
            appendLenField(sb, text);
            appendLenField(sb, desc);
            appendLenField(sb, hint);
            appendLenField(sb, checkedState);
            appendLenField(sb, left + "," + top + "," + right + "," + bottom);
            appendLenField(sb, String.join(",", sortedFlags));
            return sb.toString();
        }

        private String dedupeKey() {
            return signatureRecord();
        }
    }

    static final class TreeSignature {
        final String sha256Hex;
        final int nodeCount;

        private TreeSignature(String sha256Hex, int nodeCount) {
            this.sha256Hex = sha256Hex;
            this.nodeCount = nodeCount;
        }

        static TreeSignature compute(List<NodeSnapshot> nodes) {
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                int count = nodes == null ? 0 : nodes.size();
                if (nodes != null) {
                    for (NodeSnapshot n : nodes) {
                        byte[] rec = (n == null ? "0:" : n.signatureRecord()).getBytes(StandardCharsets.UTF_8);
                        md.update(Integer.toString(rec.length).getBytes(StandardCharsets.US_ASCII));
                        md.update((byte) '|');
                        md.update(rec);
                        md.update((byte) '\n');
                    }
                }
                return new TreeSignature(toHex(md.digest()), count);
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
        }

        boolean matches(TreeSignature other) {
            return other != null && this.sha256Hex.equals(other.sha256Hex);
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof TreeSignature)) return false;
            TreeSignature that = (TreeSignature) o;
            return this.sha256Hex.equals(that.sha256Hex);
        }

        @Override
        public int hashCode() {
            return sha256Hex.hashCode();
        }
    }

    static final class QuietWindowStatus {
        final boolean done;
        final boolean settled;
        final boolean changed;
        final String reason;
        final long elapsedMs;
        final String signature;

        QuietWindowStatus(boolean done, boolean settled, boolean changed, String reason, long elapsedMs, String signature) {
            this.done = done;
            this.settled = settled;
            this.changed = changed;
            this.reason = reason;
            this.elapsedMs = elapsedMs;
            this.signature = signature;
        }
    }

    static final class QuietWindowTracker {
        private final long firstChangeMs;
        private final long quietMs;
        private final long capMs;
        private final String baselineSignature;
        private final long startMs;

        private String lastSignature;
        private long lastChangeMs;
        private boolean sawChange;

        QuietWindowTracker(String baselineSignature, long startMs) {
            this(baselineSignature, startMs, FIRST_CHANGE_MS, QUIET_MS, CAP_MS);
        }

        QuietWindowTracker(String baselineSignature, long startMs, long firstChangeMs, long quietMs, long capMs) {
            if (firstChangeMs < 0L || quietMs < 0L || capMs < 0L) {
                throw new IllegalArgumentException("QuietWindowTracker durations must be >= 0");
            }
            this.baselineSignature = safe(baselineSignature);
            this.startMs = startMs;
            this.firstChangeMs = firstChangeMs;
            this.quietMs = quietMs;
            this.capMs = capMs;
            this.lastSignature = this.baselineSignature;
            this.lastChangeMs = startMs;
            this.sawChange = false;
        }

        QuietWindowStatus update(String currentSignature, long nowMs) {
            String cur = safe(currentSignature);
            long elapsed = Math.max(0L, nowMs - startMs);
            if (!cur.equals(lastSignature)) {
                lastSignature = cur;
                lastChangeMs = nowMs;
                sawChange = true;
            } else if (!sawChange && !cur.equals(baselineSignature)) {
                lastChangeMs = nowMs;
                sawChange = true;
            }

            if (elapsed >= capMs) {
                return new QuietWindowStatus(true, false, sawChange, "cap_reached", elapsed, cur);
            }
            if (!sawChange && elapsed >= firstChangeMs) {
                return new QuietWindowStatus(true, true, false, "no_change_timeout", elapsed, cur);
            }
            if (sawChange && Math.max(0L, nowMs - lastChangeMs) >= quietMs) {
                return new QuietWindowStatus(true, true, true, "quiet_settled", elapsed, cur);
            }
            return new QuietWindowStatus(false, false, sawChange, "waiting", elapsed, cur);
        }
    }

    /**
     * Drop nodes that are >= threshold covered by higher-z opaque non-transparent rects.
     * Input must be ordered topmost-first (highest z first).
     */
    static List<NodeSnapshot> cullOccluded(List<NodeSnapshot> topmostFirstNodes) {
        return cullOccluded(topmostFirstNodes, DEFAULT_OCCLUSION_THRESHOLD);
    }

    static List<NodeSnapshot> cullOccluded(List<NodeSnapshot> topmostFirstNodes, double threshold) {
        if (topmostFirstNodes == null || topmostFirstNodes.isEmpty()) {
            return Collections.emptyList();
        }
        double effThreshold = Double.isNaN(threshold) ? DEFAULT_OCCLUSION_THRESHOLD : threshold;
        double clamped = Math.max(0.0, Math.min(1.0, effThreshold));
        List<int[]> occluders = new ArrayList<>();
        List<NodeSnapshot> kept = new ArrayList<>(topmostFirstNodes.size());
        for (NodeSnapshot node : topmostFirstNodes) {
            if (node == null) {
                continue;
            }
            double area = node.areaDouble();
            if (area <= 0.0) {
                continue;
            }
            double covered = coveredAreaUnion(node.left, node.top, node.right, node.bottom, node.zOrder, occluders);
            if ((covered / area) >= clamped) {
                continue;
            }
            kept.add(node);
            if (node.opaque && occluders.size() < MAX_OCCLUDERS) {
                occluders.add(new int[]{node.left, node.top, node.right, node.bottom, node.zOrder});
            }
        }
        return kept;
    }

    /**
     * Returns true when {@code node} overlaps any strictly higher-zOrder window bound
     * in {@code windowBoundsWithZ} ({@code {left, top, right, bottom, zOrder}}).
     * Used to annotate nodes under unverified translucent windows without dropping them.
     */
    static boolean isOverlappedByHigherZWindow(NodeSnapshot node, List<int[]> windowBoundsWithZ) {
        if (node == null || windowBoundsWithZ == null || windowBoundsWithZ.isEmpty()) {
            return false;
        }
        for (int[] wb : windowBoundsWithZ) {
            if (wb == null || wb.length < 5 || wb[4] <= node.zOrder) {
                continue;
            }
            int cl = Math.max(node.left, wb[0]);
            int ct = Math.max(node.top, wb[1]);
            int cr = Math.min(node.right, wb[2]);
            int cb = Math.min(node.bottom, wb[3]);
            if (cr > cl && cb > ct) {
                return true;
            }
        }
        return false;
    }

    private static double coveredAreaUnion(int l, int t, int r, int b, int nodeZ, List<int[]> occluders) {
        if (occluders.isEmpty()) {
            return 0.0;
        }
        int[] xsRaw = new int[occluders.size() * 2];
        int xCount = 0;
        List<int[]> clipped = new ArrayList<>();
        for (int[] occ : occluders) {
            // Only cull against strictly higher zOrder so parents/siblings never occlude each other.
            if (occ[4] <= nodeZ) {
                continue;
            }
            int cl = Math.max(l, occ[0]);
            int ct = Math.max(t, occ[1]);
            int cr = Math.min(r, occ[2]);
            int cb = Math.min(b, occ[3]);
            if (cr > cl && cb > ct) {
                if (cl == l && ct == t && cr == r && cb == b) {
                    return ((double) ((long) r - (long) l)) * ((double) ((long) b - (long) t));
                }
                clipped.add(new int[]{cl, ct, cr, cb});
                xsRaw[xCount++] = cl;
                xsRaw[xCount++] = cr;
            }
        }
        if (clipped.isEmpty()) {
            return 0.0;
        }
        Arrays.sort(xsRaw, 0, xCount);
        int uniqX = 1;
        for (int i = 1; i < xCount; i++) {
            if (xsRaw[i] != xsRaw[uniqX - 1]) {
                xsRaw[uniqX++] = xsRaw[i];
            }
        }
        int[][] yBuf = new int[clipped.size()][2];
        double total = 0.0;
        for (int i = 0; i + 1 < uniqX; i++) {
            int x0 = xsRaw[i];
            int x1 = xsRaw[i + 1];
            if (x1 <= x0) {
                continue;
            }
            int yCount = 0;
            for (int[] c : clipped) {
                if (c[0] <= x0 && c[2] >= x1) {
                    yBuf[yCount][0] = c[1];
                    yBuf[yCount][1] = c[3];
                    yCount++;
                }
            }
            if (yCount == 0) {
                continue;
            }
            Arrays.sort(yBuf, 0, yCount, (a, z) -> {
                int cmp = Integer.compare(a[0], z[0]);
                return cmp != 0 ? cmp : Integer.compare(a[1], z[1]);
            });
            double yLen = 0.0;
            int curStart = yBuf[0][0];
            int curEnd = yBuf[0][1];
            for (int j = 1; j < yCount; j++) {
                int s = yBuf[j][0];
                int e = yBuf[j][1];
                if (s <= curEnd) {
                    curEnd = Math.max(curEnd, e);
                } else {
                    yLen += (double) ((long) curEnd - (long) curStart);
                    curStart = s;
                    curEnd = e;
                }
            }
            yLen += (double) ((long) curEnd - (long) curStart);
            total += ((double) ((long) x1 - (long) x0)) * yLen;
        }
        return total;
    }

    static List<NodeSnapshot> withoutRepeats(List<NodeSnapshot> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> seen = new HashSet<>();
        List<NodeSnapshot> out = new ArrayList<>(nodes.size());
        for (NodeSnapshot n : nodes) {
            if (n == null) {
                continue;
            }
            if (seen.add(n.dedupeKey())) {
                out.add(n);
            }
        }
        return out;
    }

    /**
     * Transitive row ordering: top, then left, with deterministic tie-breakers.
     */
    static List<NodeSnapshot> sortRowOrder(List<NodeSnapshot> nodes) {
        if (nodes == null || nodes.isEmpty()) {
            return Collections.emptyList();
        }
        List<NodeSnapshot> out = new ArrayList<>(nodes);
        out.sort(Comparator
                .comparingInt((NodeSnapshot n) -> n.top)
                .thenComparingInt(n -> n.left)
                .thenComparingInt(n -> n.bottom)
                .thenComparingInt(n -> n.right)
                .thenComparingInt(n -> n.zOrder)
                .thenComparing(n -> n.id)
                .thenComparing(n -> n.text)
                .thenComparing(n -> n.desc));
        return out;
    }

    static String normalizeCoordSpace(String rawCoordSpace) {
        if (rawCoordSpace == null || rawCoordSpace.trim().isEmpty()) {
            return "px";
        }
        String cs = rawCoordSpace.trim().toLowerCase(Locale.ROOT);
        if ("px".equals(cs) || "dp".equals(cs) || "norm1000".equals(cs)) {
            return cs;
        }
        throw new IllegalArgumentException("Unsupported coord_space: " + rawCoordSpace);
    }

    static int[] convertBounds(int left, int top, int right, int bottom, int screenW, int screenH, int dpi, String coordSpace) {
        String cs = normalizeCoordSpace(coordSpace);
        if ("px".equals(cs)) {
            return new int[]{left, top, right, bottom};
        }
        if ("dp".equals(cs)) {
            double scale = (dpi > 0 ? dpi : 160) / 160.0;
            return new int[]{
                    (int) Math.round(left / scale),
                    (int) Math.round(top / scale),
                    (int) Math.round(right / scale),
                    (int) Math.round(bottom / scale)
            };
        }
        // norm1000
        int w = screenW > 0 ? screenW : 1000;
        int h = screenH > 0 ? screenH : 1000;
        return new int[]{
                clampNorm1000(Math.round((left * 1000.0) / w)),
                clampNorm1000(Math.round((top * 1000.0) / h)),
                clampNorm1000(Math.round((right * 1000.0) / w)),
                clampNorm1000(Math.round((bottom * 1000.0) / h))
        };
    }

    static int[] convertPoint(int x, int y, int screenW, int screenH, int dpi, String coordSpace) {
        int[] b = convertBounds(x, y, x, y, screenW, screenH, dpi, coordSpace);
        return new int[]{b[0], b[1]};
    }

    static int resolveCoordPx(Object rawVal, String coordSpace, boolean isX, int widthPx, int heightPx, int densityDpi) {
        return resolveCoordPx(rawVal, coordSpace, isX ? widthPx : heightPx, densityDpi, isX ? "x" : "y");
    }

    static int resolveCoordPx(Object rawVal, String coordSpace, int dim, int dpi, String fieldName) {
        if (rawVal == null || rawVal instanceof Boolean || !(rawVal instanceof Number)) {
            throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " must be a finite non-boolean number");
        }
        double val = ((Number) rawVal).doubleValue();
        if (!Double.isFinite(val)) {
            throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " must be a finite number");
        }
        String cs;
        try {
            cs = normalizeCoordSpace(coordSpace);
        } catch (IllegalArgumentException iae) {
            throw new IllegalArgumentException("INVALID_COORD_SPACE: " + iae.getMessage(), iae);
        }
        if (val < 0.0) {
            throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " must be non-negative");
        }
        if ("px".equals(cs)) {
            if (rawVal instanceof BigDecimal) {
                try {
                    long exact = ((BigDecimal) rawVal).longValueExact();
                    if (exact < 0L || exact > Integer.MAX_VALUE) {
                        throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " out of int32 range [0, " + Integer.MAX_VALUE + "]");
                    }
                    return (int) exact;
                } catch (ArithmeticException ae) {
                    throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " must be an integer for coord_space 'px'", ae);
                }
            }
            if (rawVal instanceof BigInteger) {
                try {
                    long exact = ((BigInteger) rawVal).longValueExact();
                    if (exact < 0L || exact > Integer.MAX_VALUE) {
                        throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " out of int32 range [0, " + Integer.MAX_VALUE + "]");
                    }
                    return (int) exact;
                } catch (ArithmeticException ae) {
                    throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " out of int32 range [0, " + Integer.MAX_VALUE + "]", ae);
                }
            }
            if (Math.rint(val) != val) {
                throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " must be an integer for coord_space 'px'");
            }
            if (val > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " out of int32 range [0, " + Integer.MAX_VALUE + "]");
            }
            return (int) val;
        }
        if ("dp".equals(cs)) {
            if (val > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " out of int32 range [0, " + Integer.MAX_VALUE + "]");
            }
            double scale = (dpi > 0 ? dpi : 160) / 160.0;
            long px = Math.round(val * scale);
            if (px < 0L || px > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " out of int32 range [0, " + Integer.MAX_VALUE + "]");
            }
            return (int) px;
        }
        if (dim <= 0) {
            throw new IllegalArgumentException("COORD_INVALID: Display dimension must be positive for norm1000");
        }
        if (val < 0.0 || val > 1000.0) {
            throw new IllegalArgumentException("COORD_INVALID: " + fieldName + " out of norm1000 range [0, 1000]");
        }
        long px = Math.round((val / 1000.0) * dim);
        int maxIdx = dim - 1;
        if (px < 0L) {
            return 0;
        }
        if (px > maxIdx) {
            return maxIdx;
        }
        return (int) px;
    }

    private static int clampNorm1000(long v) {
        if (v < 0L) return 0;
        if (v > 1000L) return 1000;
        return (int) v;
    }

    static String extractTextHint(String hint) {
        return extractTextHint(hint, false);
    }

    static String extractTextHint(String hint, boolean isPassword) {
        if (hint == null) {
            return "";
        }
        String trimmed = hint.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        return isPassword ? "[REDACTED_PASSWORD]" : trimmed;
    }

    static String triStateChecked(Boolean checked, boolean checkable) {
        if (!checkable && !Boolean.TRUE.equals(checked)) {
            return "none";
        }
        if (checked == null) {
            return checkable ? "mixed" : "none";
        }
        return checked ? "true" : "false";
    }

    static String triStateCheckedFromCode(int api36State, boolean legacyChecked, boolean checkable) {
        if (api36State == CHECKED_STATE_TRUE) {
            return "true";
        }
        if (api36State == CHECKED_STATE_PARTIAL) {
            return "mixed";
        }
        if (api36State == CHECKED_STATE_FALSE) {
            return checkable ? "false" : (legacyChecked ? "true" : "none");
        }
        return checkable ? (legacyChecked ? "true" : "false") : "none";
    }

    static String normalizeCheckedState(String raw) {
        if (raw == null) {
            return "none";
        }
        String low = raw.trim().toLowerCase(Locale.ROOT);
        if ("true".equals(low) || "false".equals(low) || "mixed".equals(low) || "none".equals(low)) {
            return low;
        }
        return "none";
    }

    static Set<String> distinctFlags(List<String> flags) {
        if (flags == null || flags.isEmpty()) {
            return Collections.emptySet();
        }
        return Collections.unmodifiableSet(new LinkedHashSet<>(flags));
    }

    private static void appendLenField(StringBuilder sb, String value) {
        String v = safe(value);
        sb.append(v.length()).append(':').append(v).append('|');
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String toHex(byte[] bytes) {
        char[] hex = new char[bytes.length * 2];
        final char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int b = bytes[i] & 0xFF;
            hex[i * 2] = digits[b >>> 4];
            hex[i * 2 + 1] = digits[b & 0x0F];
        }
        return new String(hex);
    }

    static List<String> buildFlagsList(
            boolean clickable,
            boolean editable,
            boolean scrollable,
            boolean focused,
            boolean selected,
            String checkedState,
            boolean enabled
    ) {
        List<String> flags = new ArrayList<>();
        if (clickable) flags.add("clickable");
        if (editable) flags.add("editable");
        if (scrollable) flags.add("scrollable");
        if (focused) flags.add("focused");
        if (selected) flags.add("selected");
        if ("true".equals(checkedState)) flags.add("checked");
        if ("mixed".equals(checkedState)) flags.add("checked_mixed");
        if (enabled) flags.add("enabled");
        return flags;
    }

    static List<String> standardCoordSpaces() {
        return Collections.unmodifiableList(Arrays.asList("px", "dp", "norm1000"));
    }

    static int compareWindowRoot(
            int layerA, int typeA, String pkgA, int leftA, int topA, int rightA, int bottomA,
            int layerB, int typeB, String pkgB, int leftB, int topB, int rightB, int bottomB) {
        int cmp = Integer.compare(layerA, layerB);
        if (cmp != 0) return cmp;
        cmp = Integer.compare(typeA, typeB);
        if (cmp != 0) return cmp;
        cmp = safe(pkgA).compareTo(safe(pkgB));
        if (cmp != 0) return cmp;
        cmp = Integer.compare(topA, topB);
        if (cmp != 0) return cmp;
        cmp = Integer.compare(leftA, leftB);
        if (cmp != 0) return cmp;
        cmp = Integer.compare(bottomA, bottomB);
        if (cmp != 0) return cmp;
        return Integer.compare(rightA, rightB);
    }

    static boolean spatiallyRelated(int[] target, int[] anchor, String relation) {
        if (target == null || anchor == null || target.length < 4 || anchor.length < 4) {
            return false;
        }
        String rel = safe(relation);
        boolean overlapX = target[0] < anchor[2] && target[2] > anchor[0];
        boolean overlapY = target[1] < anchor[3] && target[3] > anchor[1];
        if ("below".equals(rel)) return target[1] >= anchor[3] && overlapX;
        if ("above".equals(rel)) return target[3] <= anchor[1] && overlapX;
        if ("leftOf".equals(rel)) return target[2] <= anchor[0] && overlapY;
        if ("rightOf".equals(rel)) return target[0] >= anchor[2] && overlapY;
        return false;
    }

    static boolean animationLeashStuck(String treeBlob, long elapsedMs) {
        return elapsedMs >= LEASH_STUCK_MS && safe(treeBlob).contains(STARTING_REVEAL_MARKER);
    }
}
