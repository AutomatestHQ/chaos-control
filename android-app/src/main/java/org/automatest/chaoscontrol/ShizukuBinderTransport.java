package org.automatest.chaoscontrol;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.CRC32;

/**
 * 256 KiB framed Binder transport for large payloads (#150).
 *
 * <p>Android Binder shares a 1 MB transaction buffer per process; a single large accessibility
 * tree or PNG raises {@code TransactionTooLargeException}. Payloads are split into
 * sequence-numbered frames carrying at most 256 KiB of data each (plus a 20-byte header) and reassembled
 * with a CRC32 check. Also holds the reconnect backoff (Shizuku #475) and the error classifier
 * (Android 16 SELinux #2633). Pure java.* so the JVM harness can test it.
 */
public final class ShizukuBinderTransport {
    public static final int HEADER_BYTES = 20;
    public static final int MAX_DATA_BYTES = 256 * 1024;
    public static final int MAX_FRAME_BYTES = MAX_DATA_BYTES + HEADER_BYTES;
    public static final int MAX_FRAMES = 64;
    public static final short MAGIC = (short) 0x4342; // "CB"
    public static final byte VERSION = 1;

    public static final String SELINUX_DENIED = "SELINUX_DENIED";
    public static final String TRANSACTION_TOO_LARGE = "TRANSACTION_TOO_LARGE";
    public static final String BINDER_DIED = "BINDER_DIED";
    public static final String SHIZUKU_TIMEOUT = "SHIZUKU_TIMEOUT";
    public static final String SHIZUKU_UNKNOWN = "SHIZUKU_UNKNOWN";

    private ShizukuBinderTransport() {
    }

    public static long crc32(byte[] data) {
        CRC32 c = new CRC32();
        c.update(data, 0, data.length);
        return c.getValue();
    }

    /** Split {@code payload} into framed chunks of at most 256 KiB data (+20 B header). */
    public static List<byte[]> frame(byte[] payload, int msgId) {
        if (payload == null) {
            payload = new byte[0];
        }
        int total = Math.max(1, (payload.length + MAX_DATA_BYTES - 1) / MAX_DATA_BYTES);
        if (total > MAX_FRAMES) {
            throw new IllegalArgumentException("payload exceeds " + MAX_FRAMES + " frames");
        }
        int crc = (int) crc32(payload);
        List<byte[]> out = new ArrayList<>(total);
        for (int seq = 0; seq < total; seq++) {
            int off = seq * MAX_DATA_BYTES;
            int len = Math.min(MAX_DATA_BYTES, payload.length - off);
            ByteBuffer b = ByteBuffer.allocate(HEADER_BYTES + Math.max(0, len));
            b.putShort(MAGIC).put(VERSION).put((byte) 0).putInt(msgId)
                    .putShort((short) seq).putShort((short) total).putInt(Math.max(0, len)).putInt(crc);
            if (len > 0) {
                b.put(payload, off, len);
            }
            out.add(b.array());
        }
        return out;
    }

    /** Order-tolerant, duplicate-rejecting reassembler for one message id. */
    public static final class Reassembler {
        private final int msgId;
        private byte[][] parts;
        private int received;
        private int crc;
        private int total = -1;

        public Reassembler(int msgId) {
            this.msgId = msgId;
        }

        /** Returns the full payload once every frame arrived, else {@code null}. */
        public byte[] accept(byte[] frame) {
            if (frame == null || frame.length < HEADER_BYTES || frame.length > MAX_FRAME_BYTES) {
                throw new IllegalArgumentException("bad frame size");
            }
            ByteBuffer b = ByteBuffer.wrap(frame);
            if (b.getShort() != MAGIC || b.get() != VERSION) {
                throw new IllegalArgumentException("bad frame magic/version");
            }
            b.get();
            int id = b.getInt();
            int seq = b.getShort() & 0xFFFF;
            int tot = b.getShort() & 0xFFFF;
            int len = b.getInt();
            int c = b.getInt();
            if (id != msgId) {
                throw new IllegalArgumentException("frame for another message");
            }
            if (tot < 1 || tot > MAX_FRAMES || seq >= tot || len < 0 || len != frame.length - HEADER_BYTES) {
                throw new IllegalArgumentException("bad frame header");
            }
            if (total == -1) {
                total = tot;
                crc = c;
                parts = new byte[tot][];
            } else if (tot != total || c != crc) {
                throw new IllegalArgumentException("inconsistent frame header");
            }
            if (parts[seq] != null) {
                throw new IllegalArgumentException("duplicate frame " + seq);
            }
            byte[] data = new byte[len];
            b.get(data);
            parts[seq] = data;
            received++;
            if (received < total) {
                return null;
            }
            int size = 0;
            for (byte[] p : parts) {
                size += p.length;
            }
            byte[] out = new byte[size];
            int pos = 0;
            for (byte[] p : parts) {
                System.arraycopy(p, 0, out, pos, p.length);
                pos += p.length;
            }
            if ((int) crc32(out) != crc) {
                throw new IllegalArgumentException("payload CRC mismatch");
            }
            return out;
        }
    }

    /** Exponential reconnect backoff: 250 ms doubling, capped below Shizuku's 5 s latch (#475). */
    public static long backoffMs(int attempt) {
        int a = Math.max(0, Math.min(attempt, 10));
        return Math.min(4_000L, 250L << a);
    }

    public static String classifyError(Throwable t) {
        if (t == null) {
            return SHIZUKU_UNKNOWN;
        }
        String name = t.getClass().getSimpleName();
        String msg = t.getMessage() == null ? "" : t.getMessage().toLowerCase(Locale.ROOT);
        if (name.contains("TransactionTooLarge") || msg.contains("transactiontoolarge")) {
            return TRANSACTION_TOO_LARGE;
        }
        if (name.contains("DeadObject") || msg.contains("binder died") || msg.contains("dead object")) {
            return BINDER_DIED;
        }
        if (msg.contains("avc: denied") || msg.contains("selinux") || msg.contains("scontext=")) {
            return SELINUX_DENIED;
        }
        if (name.contains("Timeout") || msg.contains("timed out") || msg.contains("timeout")) {
            return SHIZUKU_TIMEOUT;
        }
        return SHIZUKU_UNKNOWN;
    }

    /** linkToDeath-driven rebind state: delay per death, reset once bound again. */
    public static final class RebindState {
        private int attempts;

        public synchronized long onBinderDied() {
            long delay = backoffMs(attempts);
            attempts++;
            return delay;
        }

        public synchronized void onBound() {
            attempts = 0;
        }

        public synchronized int attempts() {
            return attempts;
        }
    }
}
