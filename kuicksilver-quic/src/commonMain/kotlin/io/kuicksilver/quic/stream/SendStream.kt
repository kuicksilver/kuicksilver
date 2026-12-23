// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.stream

import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark

/**
 * RFC 9000 section 3.1, plus [ResetAt]: RESET_STREAM_AT was sent (draft-ietf-quic-reliable-stream-reset section 3) and the
 * bytes below the reliable size are still being delivered; once they are acknowledged the stream is [ResetSent].
 */
internal enum class SendState { Ready, Send, DataSent, ResetAt, ResetSent, DataRecvd, ResetRecvd }

/**
 * What the ring buffers of a connection's streams hold allocated, acknowledged or not ([bytes]). The shared send buffer
 * (`maxSendBuffer`) bounds the bytes written and not acknowledged, not what stays allocated once they were: above [maxBytes] (the same
 * size) an acknowledgement leaves its stream's ring smaller than four times what the stream still holds, and an empty one is let go.
 * The allocation is then at most [maxBytes] plus, per stream, [SendStream.ringBound] of what it holds (a ring grows by doubling, so
 * to less than that).
 */
internal class SendRingBudget(
    val maxBytes: Long,
) {
    var bytes: Long = 0
}

/**
 * The sending half of a stream (RFC 9000 section 3.1): bytes are kept in chunks until acknowledged; lost ranges are
 * re-queued ahead of new data. Flow control and the global send buffer are enforced by the manager.
 */
internal class SendStream(
    val id: Long,
    var priority: StreamPriority,
    /** The connection's count of ring bytes; null for the CRYPTO streams, which carry little, and a scheduling group's token. */
    private val budget: SendRingBudget? = null,
) {
    var state: SendState = SendState.Ready

    /** [StreamScheduler] bookkeeping: the queue holding this stream (-1 when unscheduled), its heap slot or list neighbours. */
    internal var schedQueue = -1
    internal var schedIndex = 0
    internal var schedPrev: SendStream? = null
    internal var schedNext: SendStream? = null

    /**
     * The stream carries a tunnel (an HTTP CONNECT): while scheduled it is also on [StreamScheduler]'s tunnel list, through
     * [tunnelPrev] and [tunnelNext], and gets a share of the frames whatever its urgency (RFC 9218 section 10.1).
     */
    internal var tunnel = false
    internal var tunnelPrev: SendStream? = null
    internal var tunnelNext: SendStream? = null

    /** Queued in [StreamManager]'s list of streams waiting for connection-level credit. */
    internal var connBlocked = false

    /** In the manager's list of streams blocked at their own flow-control limit (STREAM_DATA_BLOCKED reported). */
    internal var streamBlockedListed = false

    /** The scheduling group (a WebTransport session) this stream belongs to, or null ([StreamScheduler]). */
    internal var group: SchedGroup? = null

    /** For a group's token in an incremental list: the group, and the queue whose members it stands for. */
    internal var tokenFor: SchedGroup? = null
    internal var tokenQ = -1

    /** The scheduler's heap key: the id, or for an incremental group member its turn. */
    internal var schedSeq = 0L

    /** The last write was cut short at the peer's credit for the stream: a writer waits for MAX_STREAM_DATA. */
    internal var creditRefused = false

    /** In [StreamManager]'s set of writers refused for the connection's credit (MAX_DATA). */
    internal var connRefused = false

    /** In [StreamManager]'s set of writers refused for room in the shared send buffer. */
    internal var bufferRefused = false

    /** When its data last moved, as of the last change of what it waits for ([StreamManager.sendMovedAt]); 0 before any did. */
    internal var movedAt = TimeMark(0)

    /** The final size reported for it (ConnectionEvent.StreamFinalSize, raised once), or -1 before. */
    internal var reportedFinalSize = -1L

    /**
     * Unacknowledged bytes in a ring buffer: [head] is the ring index of stream offset [releasedUpTo]; it grows by doubling to the
     * high-water mark and is kept while the connection's rings are within their [budget] ([fitRing]). Empty until the first write:
     * of a connection's four CRYPTO streams one is never written (0-RTT has none) and the others carry a few hundred bytes to a few
     * KiB, and a stream that only receives sends nothing (P.3: 4 KiB per stream up front was a sixth of what a handshake allocated).
     */
    private var ring = EMPTY
    private var head = 0

    /** Test hooks: the ring's size, and the bytes copied from one ring to another, to prove shrinking does not copy the backlog. */
    internal val capacityForTest: Int get() = ring.size
    internal var bytesMovedForTest: Long = 0
        private set

    /** Replaces the ring, its bytes moved to the front, and keeps the connection's count ([SendRingBudget.bytes]) exact. */
    private fun resizeRing(size: Int) {
        val r = if (size == 0) EMPTY else ByteArray(size)
        val count = buffered.toInt()
        val first = minOf(count, ring.size - head)
        ring.copyInto(r, 0, head, head + first)
        if (first < count) ring.copyInto(r, first, 0, count - first)
        bytesMovedForTest += count
        budget?.let { it.bytes += r.size - ring.size }
        ring = r
        head = 0
    }

    /**
     * After bytes left the buffer: a stream that sends nothing more keeps no ring, and over the connection's [budget] an empty one
     * goes and one of [ringBound] or more shrinks to half of that, twice what it holds. The gap between the two keeps the copies
     * linear in the bytes written and acknowledged: after a shrink the next one needs the backlog to halve, and a growth needs it to
     * double.
     */
    private fun fitRing() {
        val b = budget
        val size =
            when {
                state == SendState.DataRecvd || state == SendState.ResetSent -> 0
                b == null || b.bytes <= b.maxBytes -> return
                buffered == 0L -> 0
                ring.size < ringBound(buffered) -> return
                else -> (ringBound(buffered) / 2).toInt()
            }
        if (size < ring.size) resizeRing(size)
    }

    /** Total bytes handed to this stream (the next write offset). */
    var written: Long = 0
        private set

    /** New data below this offset has been sent at least once. */
    var sentEnd: Long = 0
        private set

    /** Acknowledged bytes above the released prefix: disjoint, non-adjacent (start, end) pairs, ascending. */
    private var ackedRanges = LongArray(16)
    private var ackedCount = 0

    /**
     * Bytes to retransmit: disjoint (start, end) pairs, ascending, none of them acknowledged. [onAcked] takes acknowledged bytes
     * out at once and [onLost] queues only unacknowledged ones, so [hasPending] and [nextRange] need no pass over the queue: a
     * receiver that acknowledges every other packet leaves thousands of ranges on each side, and a pass per MAX_STREAM_DATA cost
     * O(lost x acknowledged) per frame (0.2.1 review; quic-go likewise drops acknowledged frames from its retransmission queue
     * when the ACK arrives).
     */
    private var lost = LongArray(8)
    private var lostCount = 0
    var finQueued: Boolean = false
        private set
    var finSent: Boolean = false
        private set
    var finAcked: Boolean = false
        private set

    /**
     * The FIN has to go out, for the first time or again after a loss. Never once it was acknowledged, also when it was queued
     * again before the acknowledgment came: RFC 9000 section 3.3, "A sender MUST NOT send any of these frames from a terminal
     * state ("Data Recvd" or "Reset Recvd")".
     */
    private val finDue: Boolean get() = finQueued && !finSent && !finAcked

    /** Bytes still buffered (not yet released by acknowledgement). */
    var buffered: Long = 0
        private set

    /** Every byte ever taken into the buffer; minus [buffered], the bytes released (acknowledged or dropped by a reset). */
    var enqueuedTotal: Long = 0
        private set

    /** Test hook: range comparisons made by the lost/acknowledged bookkeeping, to prove its cost per call stays bounded. */
    internal var rangeStepsForTest: Long = 0
        private set

    /**
     * Something that was sent once has to go again: lost bytes, or a lost FIN (only a sent FIN makes the state [SendState.DataSent]).
     * RFC 9000 section 13.3: "Endpoints SHOULD prioritize retransmission of data over sending new data", and the end of the stream
     * is what a reader of all its bytes still waits for.
     */
    val hasRetransmit: Boolean get() = lostCount > 0 || (finDue && state == SendState.DataSent)

    /** Bytes written but never sent are waiting. */
    val hasUnsent: Boolean get() = sentEnd < written

    /** The application can still write: not reset (RESET_STREAM or RESET_STREAM_AT) and no FIN queued. */
    val takesWrites: Boolean get() =
        state != SendState.ResetSent && state != SendState.ResetRecvd && state != SendState.ResetAt && !finQueued

    /** A copy of the bytes queued for retransmission, for [restoreRetransmit]. */
    fun saveRetransmit(): LongArray = lost.copyOf(2 * lostCount)

    /**
     * Puts the retransmission queue back as [saved] had it: what was queued and sent in between to another address (the server's
     * mirrored handshake flight) is not resent on the active path because of that. Only valid while nothing was acknowledged or
     * declared lost in between.
     */
    fun restoreRetransmit(saved: LongArray) {
        if (saved.size > lost.size) lost = saved.copyOf(maxOf(8, saved.size))
        saved.copyInto(lost)
        lostCount = saved.size / 2
    }

    /** Offset of the next range [nextRange] would pick (for sizing the frame header). */
    val nextOffset: Long get() = if (lostCount > 0) lost[0] else sentEnd

    /** The acknowledged prefix: bytes below it are released. */
    var releasedUpTo: Long = 0
        private set

    /** RESET_STREAM_AT: the bytes below this still go out and are retransmitted; -1 without one. */
    var reliableSize: Long = -1
        private set

    /** The final size a RESET_STREAM_AT announced; -1 before one was. */
    private var resetAtFinalSize: Long = -1

    /** The application error code of the RESET_STREAM_AT, sent once [resetAtDue]. */
    var resetAtCode: Long = 0
        private set

    /**
     * RESET_STREAM_AT waits until every reliable byte was sent once (draft-ietf-quic-reliable-stream-reset-11 section 4: its
     * final size must stay within the peer's flow-control limits, and the bytes up to [sentEnd] already are).
     */
    val resetAtDue: Boolean get() = state == SendState.ResetAt && resetAtFinalSize < 0 && sentEnd >= reliableSize

    /** The RESET_STREAM_AT goes out now: its final size is what was sent. */
    fun announceResetAt(): Long {
        resetAtFinalSize = sentEnd
        return sentEnd
    }

    /** The final size of a reset (RFC 9000 section 4.5): what was sent, or what an earlier RESET_STREAM_AT announced. */
    val finalSizeForReset: Long get() = maxOf(sentEnd, resetAtFinalSize)

    val hasPending: Boolean get() {
        if (state == SendState.ResetSent ||
            state == SendState.ResetRecvd
        ) {
            return false
        }
        return lostCount > 0 || sentEnd < written || finDue
    }

    fun enqueue(
        data: ByteArray,
        off: Int,
        len: Int,
        fin: Boolean,
    ) {
        check(!finQueued) { "stream $id already closed for writing" }
        if (len >
            0
        ) {
            reserve(len)
            val tail = ((head + buffered) % ring.size).toInt()
            val first = minOf(len, ring.size - tail)
            data.copyInto(
                ring,
                tail,
                off,
                off + first,
            )
            if (first < len) data.copyInto(ring, 0, off + first, off + len)
            written += len
            buffered += len
            enqueuedTotal += len
        }
        if (fin) finQueued = true
        if (state == SendState.Ready) state = SendState.Send
    }

    /** Picks the next range to send (lost first), at most [max] bytes; returns false when nothing fits. */
    fun nextRange(
        max: Int,
        out: SendRange,
    ): Boolean {
        if (lostCount >
            0
        ) {
            val s = lost[0]
            val e = minOf(lost[1], s + max)
            out.offset = s
            out.length = (e - s).toInt()
            // a resent range never carries the FIN: one still in flight needs no copy, a lost one goes as an empty frame of
            // its own. quiche's receiver takes the final size from a frame whose bytes it already read, drops the frame as a
            // duplicate and never wakes the application for the FIN (interop run 20261015-170940, kuicksilver->quiche:handshakeloss)
            out.fin = false
            return out.length > 0
        }
        if (sentEnd <
            written
        ) {
            val e = minOf(written, sentEnd + max)
            out.offset = sentEnd
            out.length = (e - sentEnd).toInt()
            out.fin =
                finQueued && e == written
            return out.length > 0
        }
        if (finDue) {
            out.offset = written
            out.length = 0
            out.fin = true
            return true
        }
        return false
    }

    /** Copies [len] bytes from stream offset [offset] (not below the released prefix) into [into]. */
    fun copy(
        offset: Long,
        into: ByteArray,
        intoOff: Int,
        len: Int,
    ) {
        require(offset >= releasedUpTo && offset + len <= written) { "copy $offset+$len outside [$releasedUpTo, $written)" }
        if (len == 0) return // a FIN-only frame: no bytes, and a stream never written has no ring yet
        val idx = ((head + (offset - releasedUpTo)) % ring.size).toInt()
        val first = minOf(len, ring.size - idx)
        ring.copyInto(into, intoOff, idx, idx + first)
        if (first < len) ring.copyInto(into, intoOff + first, 0, len - first)
    }

    private fun reserve(extra: Int) {
        val needed = buffered + extra
        if (needed <= ring.size) return
        var size = maxOf(ring.size.toLong(), MIN_RING.toLong())
        while (size < needed) size *= 2
        resizeRing(minOf(size, maxOf(needed, MAX_RING.toLong())).toInt())
    }

    fun markSent(
        offset: Long,
        len: Int,
        fin: Boolean = false,
    ) {
        val end = offset + len
        if (lostCount > 0 && lost[0] == offset) {
            if (end >= lost[1]) removeLost(0) else lost[0] = end
        }
        if (end > sentEnd) sentEnd = end
        if (fin) {
            finSent = true
            if (state == SendState.Send) state = SendState.DataSent
        }
    }

    private fun removeLost(i: Int) = removeLost(i, i + 1)

    /** Removes the pairs [from] until [to] of [lost]. */
    private fun removeLost(
        from: Int,
        to: Int,
    ) {
        if (to <= from) return
        lost.copyInto(lost, 2 * from, 2 * to, 2 * lostCount)
        lostCount -= to - from
    }

    private fun insertLost(
        i: Int,
        start: Long,
        end: Long,
    ) {
        if (2 * lostCount + 2 > lost.size) lost = lost.copyOf(lost.size * 2)
        lost.copyInto(lost, 2 * i + 2, 2 * i, 2 * lostCount)
        lost[2 * i] = start
        lost[2 * i + 1] = end
        lostCount++
    }

    /** The index of the first of [count] ascending (start, end) pairs in [ranges] that ends above [pos]; [count] when none does. */
    private fun firstEndingAbove(
        ranges: LongArray,
        count: Int,
        pos: Long,
    ): Int {
        var lo = 0
        var hi = count
        while (lo < hi) {
            rangeStepsForTest++
            val mid = (lo + hi) ushr 1
            if (ranges[2 * mid + 1] > pos) hi = mid else lo = mid + 1
        }
        return lo
    }

    fun onLost(
        offset: Long,
        len: Int,
        fin: Boolean = false,
    ) {
        if (state == SendState.ResetSent || state == SendState.ResetRecvd) return
        // queue only what is not acknowledged: the gaps between the acknowledged ranges inside [offset, offset + len)
        var start = maxOf(offset, releasedUpTo)
        // after RESET_STREAM_AT only the bytes below the reliable size are delivered
        val end = if (state == SendState.ResetAt) minOf(offset + len, reliableSize) else offset + len
        var a = firstEndingAbove(ackedRanges, ackedCount, start)
        while (start < end) {
            rangeStepsForTest++
            if (a < ackedCount && ackedRanges[2 * a] <= start) {
                start = ackedRanges[2 * a + 1]
                a++
                continue
            }
            val gapEnd = if (a < ackedCount) minOf(end, ackedRanges[2 * a]) else end
            addLost(start, gapEnd)
            start = gapEnd
        }
        // the FIN goes again ([hasPending], [nextRange]); the stream stays in "Data Sent": RFC 9000 section 3.1 has no way back
        // to "Send" ("In this state, the endpoint only retransmits stream data as necessary")
        if (fin && !finAcked && state != SendState.ResetAt) finSent = false
    }

    /**
     * Queues [start, end) for retransmission, merged with the ranges it overlaps or touches. The same range can be declared lost
     * twice (an original and its PTO probe): the queue stays a set of disjoint ranges, or one packet would carry the bytes twice
     * and a peer like quiche fails the handshake on the duplicate.
     */
    private fun addLost(
        start: Long,
        end: Long,
    ) {
        var s = start
        var e = end
        val i = firstEndingAbove(lost, lostCount, s - 1) // the first range ending at or after s
        var j = i
        while (j < lostCount && lost[2 * j] <= e) {
            rangeStepsForTest++
            s = minOf(s, lost[2 * j])
            e = maxOf(e, lost[2 * j + 1])
            j++
        }
        if (j == i) {
            insertLost(i, s, e)
            return
        }
        lost[2 * i] = s
        lost[2 * i + 1] = e
        removeLost(i + 1, j)
    }

    /** Takes the acknowledged [start, end) out of the retransmission queue: what was lost and then acknowledged is not resent. */
    private fun removeAckedFromLost(
        start: Long,
        end: Long,
    ) {
        var i = firstEndingAbove(lost, lostCount, start)
        if (i < lostCount && lost[2 * i] < start) {
            if (lost[2 * i + 1] > end) { // the acknowledged bytes are inside this range: split it
                insertLost(i + 1, end, lost[2 * i + 1])
                lost[2 * i + 1] = start
                return
            }
            lost[2 * i + 1] = start
            i++
        }
        var j = i
        while (j < lostCount && lost[2 * j + 1] <= end) {
            rangeStepsForTest++
            j++
        }
        removeLost(i, j)
        if (i < lostCount && lost[2 * i] < end) lost[2 * i] = end
    }

    /** Returns the number of buffered bytes released. */
    fun onAcked(
        offset: Long,
        len: Int,
        fin: Boolean = false,
    ): Long {
        if (fin) finAcked = true
        if (len > 0) {
            addAcked(offset, offset + len)
            if (lostCount > 0) removeAckedFromLost(offset, offset + len)
        }
        var released = 0L
        if (ackedCount > 0 && ackedRanges[0] <= releasedUpTo &&
            ackedRanges[1] > releasedUpTo
        ) {
            // bytes past [written] are not in the buffer: RESET_STREAM_AT dropped them after they were sent
            released = maxOf(0L, minOf(ackedRanges[1], written) - releasedUpTo)
            releasedUpTo = ackedRanges[1]
        }
        if (released > 0) head = ((head + released) % ring.size).toInt()
        buffered -= released
        if (finAcked && buffered == 0L && finQueued) state = SendState.DataRecvd
        // the reliable part arrived and the frame went out
        if (state == SendState.ResetAt && releasedUpTo >= reliableSize && resetAtFinalSize >= 0) state = SendState.ResetSent
        fitRing()
        return released
    }

    private fun addAcked(
        start: Long,
        end: Long,
    ) {
        val i = firstEndingAbove(ackedRanges, ackedCount, start - 1) // the first range ending at or after start
        var j = i
        var s = start
        var e = end
        while (j < ackedCount && ackedRanges[2 * j] <= e) {
            rangeStepsForTest++
            s = minOf(s, ackedRanges[2 * j])
            e = maxOf(e, ackedRanges[2 * j + 1])
            j++
        }
        if (j == i) {
            if (2 * ackedCount + 2 > ackedRanges.size) ackedRanges = ackedRanges.copyOf(ackedRanges.size * 2)
            ackedRanges.copyInto(ackedRanges, 2 * i + 2, 2 * i, 2 * ackedCount)
            ackedCount++
        } else if (j > i + 1) {
            ackedRanges.copyInto(ackedRanges, 2 * i + 2, 2 * j, 2 * ackedCount)
            ackedCount -= j - i - 1
        }
        ackedRanges[2 * i] = s
        ackedRanges[2 * i + 1] = e
    }

    /**
     * RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset section 3): the bytes below [reliable] (at most [written]) keep
     * being sent and retransmitted, everything after them is dropped, and no FIN goes out. Returns the buffered bytes
     * released. The stream is [SendState.ResetSent] at once when those bytes were all acknowledged already.
     */
    fun resetAt(
        reliable: Long,
        code: Long,
    ): Long {
        require(reliable in 0..written) { "reliable size $reliable outside 0..$written" }
        resetAtCode = code
        reliableSize = reliable
        finQueued = false
        finSent = false
        val keep = maxOf(reliable, releasedUpTo)
        val released = written - keep
        written = keep
        buffered -= released
        // retransmissions only below the reliable size
        var i = 0
        while (i < lostCount) {
            if (lost[2 * i] >= reliable) {
                lostCount = i
                break
            }
            if (lost[2 * i + 1] > reliable) lost[2 * i + 1] = reliable
            i++
        }
        state = SendState.ResetAt // ResetSent once the reliable bytes are acknowledged ([onAcked]) and the frame went out
        fitRing()
        return released
    }

    /**
     * Abandons the stream (RESET_STREAM): pending data is dropped; returns the buffered bytes released. Bytes written but never
     * sent are gone with it ([written] comes down to [sentEnd], as [resetAt] lowers it to the reliable size), so nothing of the
     * stream waits for flow credit any more: RFC 9000 section 3.1, "A sender MUST NOT send a STREAM or STREAM_DATA_BLOCKED frame
     * for a stream in the "Reset Sent" state or any terminal state".
     */
    fun reset(): Long {
        val released = buffered
        head = 0
        buffered = 0
        lostCount = 0
        if (written > sentEnd) written = sentEnd
        state = SendState.ResetSent
        fitRing()
        return released
    }

    internal companion object {
        private val EMPTY = ByteArray(0)

        /** The first ring. */
        const val MIN_RING = 1024

        /** The largest ring: `flowControl { maxSendBuffer }` is at most this. */
        private const val MAX_RING = 1 shl 30

        /** Over the budget, a ring that holds [held] bytes is smaller than this after an acknowledgement, and always after a growth. */
        fun ringBound(held: Long): Long = 4 * maxOf(held, MIN_RING.toLong())
    }
}

/** A range of stream data picked for sending. */
internal class SendRange {
    var offset: Long = 0
    var length: Int = 0
    var fin: Boolean = false
}
