package org.automatest.chaoscontrol;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Pure-JDK-17 deadline-aware FIFO command queue gate with Stop-Guide bulk cancellation
 * and bounded LRU idempotency ledger (`MAX_IDEMPOTENCY_ENTRIES = 64`, `24h` TTL).
 * Zero android.* or org.json.* dependencies for direct JDK 17 compilation and testing.
 */
final class CommandQueueGate {
    static final String CANCELLED_STOP_GUIDE = "CANCELLED_STOP_GUIDE";
    static final String DEADLINE_EXPIRED = "DEADLINE_EXPIRED";
    static final int MAX_IDEMPOTENCY_ENTRIES = 64;
    static final long IDEMPOTENCY_TTL_MS = 24L * 60L * 60L * 1000L;

    static final class IdempotentReceipt {
        final String taskId;
        final String stepsSha256;
        final String receiptJson;
        final long recordedAtMs;

        IdempotentReceipt(String taskId, String stepsSha256, String receiptJson, long recordedAtMs) {
            this.taskId = taskId;
            this.stepsSha256 = stepsSha256;
            this.receiptJson = receiptJson;
            this.recordedAtMs = recordedAtMs;
        }
    }

    static final class InFlightEntry {
        final String stepsSha256;
        final long markedAtMs;

        InFlightEntry(String stepsSha256, long markedAtMs) {
            this.stepsSha256 = stepsSha256;
            this.markedAtMs = markedAtMs;
        }
    }

    static final class TaskStatusView {
        final String taskId;
        final String status; // "unknown" | "in_flight" | "completed"
        final String receiptJson;

        TaskStatusView(String taskId, String status, String receiptJson) {
            this.taskId = taskId;
            this.status = status;
            this.receiptJson = receiptJson;
        }
    }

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
    private final LinkedHashMap<String, IdempotentReceipt> idempotencyLedger =
            new LinkedHashMap<String, IdempotentReceipt>(MAX_IDEMPOTENCY_ENTRIES + 1, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, IdempotentReceipt> eldest) {
                    return size() > MAX_IDEMPOTENCY_ENTRIES;
                }
            };
    private final Map<String, InFlightEntry> inFlightTasks = new LinkedHashMap<>();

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

    private static String idempotencyKey(String taskId, String stepsSha256) {
        return (taskId == null ? "" : taskId.trim()) + "::" + (stepsSha256 == null ? "" : stepsSha256.trim().toLowerCase());
    }

    private void pruneExpiredReceipts(long nowMs) {
        Iterator<Map.Entry<String, IdempotentReceipt>> it = idempotencyLedger.entrySet().iterator();
        while (it.hasNext()) {
            IdempotentReceipt rec = it.next().getValue();
            if (nowMs - rec.recordedAtMs > IDEMPOTENCY_TTL_MS) {
                it.remove();
            }
        }
    }

    private void pruneExpiredInFlight(long nowMs) {
        Iterator<Map.Entry<String, InFlightEntry>> it = inFlightTasks.entrySet().iterator();
        while (it.hasNext()) {
            InFlightEntry entry = it.next().getValue();
            if (nowMs - entry.markedAtMs > IDEMPOTENCY_TTL_MS) {
                it.remove();
            }
        }
    }

    synchronized boolean markTaskInFlight(String taskId, String stepsSha256) {
        return markTaskInFlight(taskId, stepsSha256, System.currentTimeMillis());
    }

    synchronized boolean markTaskInFlight(String taskId, String stepsSha256, long nowMs) {
        if (taskId == null || taskId.trim().isEmpty()) {
            return false;
        }
        pruneExpiredInFlight(nowMs);
        String tid = taskId.trim();
        if (inFlightTasks.size() >= MAX_IDEMPOTENCY_ENTRIES && !inFlightTasks.containsKey(tid)) {
            return false;
        }
        inFlightTasks.put(tid, new InFlightEntry(stepsSha256 == null ? "" : stepsSha256.trim().toLowerCase(), nowMs));
        return true;
    }

    synchronized int inFlightCount() {
        return inFlightTasks.size();
    }

    synchronized void clearTaskInFlight(String taskId) {
        if (taskId == null || taskId.trim().isEmpty()) {
            return;
        }
        inFlightTasks.remove(taskId.trim());
    }

    synchronized IdempotentReceipt lookupIdempotentReceipt(String taskId, String stepsSha256, long nowMs) {
        if (taskId == null || taskId.trim().isEmpty() || stepsSha256 == null || stepsSha256.trim().isEmpty()) {
            return null;
        }
        pruneExpiredReceipts(nowMs);
        return idempotencyLedger.get(idempotencyKey(taskId, stepsSha256));
    }

    synchronized void recordIdempotentReceipt(String taskId, String stepsSha256, String receiptJson, long nowMs) {
        if (taskId == null || taskId.trim().isEmpty() || stepsSha256 == null || stepsSha256.trim().isEmpty()) {
            return;
        }
        pruneExpiredReceipts(nowMs);
        String tid = taskId.trim();
        String sha = stepsSha256.trim().toLowerCase();
        inFlightTasks.remove(tid);
        idempotencyLedger.put(idempotencyKey(tid, sha), new IdempotentReceipt(tid, sha, receiptJson == null ? "{}" : receiptJson, nowMs));
    }

    synchronized TaskStatusView getTaskStatus(String taskId, long nowMs) {
        String tid = taskId == null ? "" : taskId.trim();
        if (tid.isEmpty()) {
            return new TaskStatusView("", "unknown", "");
        }
        pruneExpiredReceipts(nowMs);
        pruneExpiredInFlight(nowMs);
        if (inFlightTasks.containsKey(tid)) {
            return new TaskStatusView(tid, "in_flight", "");
        }
        IdempotentReceipt matched = null;
        for (IdempotentReceipt rec : idempotencyLedger.values()) {
            if (tid.equals(rec.taskId)) {
                matched = rec;
            }
        }
        if (matched != null) {
            return new TaskStatusView(tid, "completed", matched.receiptJson);
        }
        return new TaskStatusView(tid, "unknown", "");
    }
}
