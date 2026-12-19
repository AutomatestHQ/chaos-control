package org.automatest.chaoscontrol;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.function.LongSupplier;

/**
 * Pure-JDK-17 deadline-aware FIFO command queue gate with Stop-Guide bulk cancellation.
 * Zero android.* or org.json.* dependencies for direct JDK 17 compilation and testing.
 */
final class CommandQueueGate {
    static final String CANCELLED_STOP_GUIDE = "CANCELLED_STOP_GUIDE";
    static final String DEADLINE_EXPIRED = "DEADLINE_EXPIRED";

    static final class Ticket {
        final long seq;
        final String cmd;
        final long deadlineMs;
        volatile String rejectReason;
        boolean released;

        Ticket(long seq, String cmd, long deadlineMs, String rejectReason) {
            this.seq = seq;
            this.cmd = cmd == null ? "" : cmd;
            this.deadlineMs = deadlineMs;
            this.rejectReason = rejectReason;
            this.released = rejectReason != null;
        }

        boolean isRejected() {
            return rejectReason != null;
        }
    }

    static final class GateResult {
        final boolean admitted;
        final String errorCode;

        private GateResult(boolean admitted, String errorCode) {
            this.admitted = admitted;
            this.errorCode = errorCode;
        }

        static GateResult allow() {
            return new GateResult(true, "");
        }

        static GateResult reject(String code) {
            return new GateResult(false, code);
        }
    }

    private final Deque<Ticket> queue = new ArrayDeque<>();
    private long nextSeq = 1L;
    private Ticket activeHead = null;

    synchronized Ticket enqueue(String cmd, long deadlineMs, long nowMs) {
        if (nowMs >= deadlineMs) {
            return new Ticket(nextSeq++, cmd, deadlineMs, DEADLINE_EXPIRED);
        }
        Ticket ticket = new Ticket(nextSeq++, cmd, deadlineMs, null);
        queue.addLast(ticket);
        return ticket;
    }

    GateResult awaitTurn(Ticket ticket, LongSupplier clockMs) {
        if (ticket == null) {
            return GateResult.reject(DEADLINE_EXPIRED);
        }
        LongSupplier clock = clockMs == null ? System::currentTimeMillis : clockMs;
        synchronized (this) {
            while (true) {
                if (ticket.rejectReason != null) {
                    queue.remove(ticket);
                    return GateResult.reject(ticket.rejectReason);
                }
                long now = clock.getAsLong();
                if (now >= ticket.deadlineMs) {
                    ticket.rejectReason = DEADLINE_EXPIRED;
                    ticket.released = true;
                    queue.remove(ticket);
                    notifyAll();
                    return GateResult.reject(DEADLINE_EXPIRED);
                }
                // Evict expired entries ahead of this ticket so stale work never blocks live callers.
                while (!queue.isEmpty() && queue.peekFirst() != ticket) {
                    Ticket head = queue.peekFirst();
                    if (head.rejectReason != null || now >= head.deadlineMs) {
                        if (head.rejectReason == null) {
                            head.rejectReason = DEADLINE_EXPIRED;
                        }
                        head.released = true;
                        queue.removeFirst();
                    } else {
                        break;
                    }
                }
                if (activeHead == null && queue.peekFirst() == ticket) {
                    activeHead = ticket;
                    queue.removeFirst();
                    return GateResult.allow();
                }
                long waitMs = Math.max(1L, Math.min(50L, ticket.deadlineMs - now));
                try {
                    wait(waitMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    ticket.rejectReason = CANCELLED_STOP_GUIDE;
                    ticket.released = true;
                    queue.remove(ticket);
                    notifyAll();
                    return GateResult.reject(CANCELLED_STOP_GUIDE);
                }
            }
        }
    }

    synchronized void release(Ticket ticket) {
        if (ticket == null || ticket.released) {
            return;
        }
        ticket.released = true;
        if (activeHead == ticket) {
            activeHead = null;
        } else {
            queue.remove(ticket);
        }
        notifyAll();
    }

    /**
     * Cancel all queued entries immediately (called on Stop Guide / owner takeover).
     */
    synchronized int expireAll() {
        int cancelled = 0;
        while (!queue.isEmpty()) {
            Ticket t = queue.removeFirst();
            if (t.rejectReason == null) {
                t.rejectReason = CANCELLED_STOP_GUIDE;
                t.released = true;
                cancelled++;
            }
        }
        notifyAll();
        return cancelled;
    }

    synchronized int pendingCount() {
        return queue.size();
    }
}
