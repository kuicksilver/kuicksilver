// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import io.kuicksilver.quic.TimeMark
import kotlin.time.Duration

/**
 * The burst a path has shown to take whole: what RFC 9002 section 7.7 asks for before a sender may exceed the initial window ("A
 * sender with knowledge that the network path to the receiver can absorb larger bursts MAY use a higher limit"). What the window
 * carries per round trip is no such knowledge: 300 Mbit/s fit through a queue of 16 kB, a burst of 18 kB does not. So it is learnt
 * from the bursts themselves:
 *
 * - the limit starts at the initial window and grows by a quarter when a burst that used it was acknowledged whole. One burst is
 *   followed at a time (when it left, its bytes, those acknowledged);
 * - a packet lost past the initial window of its burst ([onSent] tells which) says that the burst was too large: the limit falls
 *   back to the initial window and grows again only to below the size that failed. That size is tried again after [FIRST_WAIT] round
 *   trips without a loss, then four times as many after each failure, at most [LONGEST_WAIT]; it starts over when what was
 *   allowed again held for longer than that;
 * - two kinds of losses say nothing: one within the initial window of its burst, and one behind a queue that already held more
 *   than the burst (as CUBIC fills it, and BBR when it probes): the queue is full, not too short for the burst. The queue is the
 *   pacing rate x (the smallest RTT of the last round trip - the smallest since the last loss), which ACKs that come in batches
 *   do not raise;
 * - a fall whose losses were all spurious is taken back, or packets that arrive out of order would keep the bursts small;
 * - it is forgotten after idle and persistent congestion ([reset]) and when no burst of at least half its size was acknowledged for
 *   [FRESH] round trips, since a path's queues change. What failed and the wait stay: they only make it smaller.
 *
 * A path at which packets are lost at random keeps the initial window most of the time: such a loss looks like a burst's. Made
 * once per path, when a burst above the initial window first comes into question ([Pacer.burst]), never per packet.
 */
internal class BurstLimit {
    /** Proven bytes; 0: the initial window. */
    private var limit = 0L

    /** The size that failed last: not tried again before the wait is over. */
    private var failed = Long.MAX_VALUE

    /** Round trips to wait before that, from [waitFrom], the last loss. */
    private var wait = 0
    private var waitFrom = TimeMark(0)

    /** When [failed] was allowed again; [TimeMark.NEVER]: it is not. */
    private var allowedSince = TimeMark(0)
    private var provenAt = TimeMark(0)

    // the last fall, to take it back
    private var fellAt = TimeMark.NEVER
    private var limitBefore = 0L
    private var failedBefore = Long.MAX_VALUE
    private var waitBefore = 0
    private var allowedBefore = TimeMark(0)
    private var lossesSinceFall = 0
    private var verdictAt = TimeMark(0)
    private var lossesOfVerdict = 0

    // the burst that leaves now: its bytes not yet covered by the pacing rate
    private var ahead = 0L
    private var lastSent = TimeMark(0)
    private var base = 0L
    private var datagram = 0
    private var rate = 0L

    // the burst followed: it left between [from] and [to]
    private var from = TimeMark(0)
    private var to = TimeMark(0)
    private var sent = 0L
    private var acknowledged = 0L
    private var collecting = false
    private var following = false

    // the queue: the smallest RTT of this round trip, of the last whole one, and since the last loss
    private var roundAt = TimeMark(0)
    private var roundRtt = Long.MAX_VALUE
    private var lastRoundRtt = Long.MAX_VALUE
    private var lowestRtt = Long.MAX_VALUE
    private var lossAt = TimeMark(0)
    private var lossOfFullQueue = false

    /**
     * What may leave at once at [now], at least [base], the bound without knowledge of the path; [rate] (positive) and [datagram] are
     * those of the packets sent until the next call.
     */
    fun bytes(
        now: TimeMark,
        smoothedRtt: Duration,
        base: Long,
        rate: Long,
        datagram: Int,
    ): Long {
        this.base = base
        this.rate = rate
        this.datagram = datagram
        return if (limit <= base || now - provenAt > smoothedRtt * FRESH) base else limit
    }

    /**
     * A packet left; true when it went past the first [base] bytes of its burst. [idle]: nothing waited for the pacer, so a round trip
     * without a packet was an idle time, and what the path took before it proves nothing.
     */
    fun onSent(
        now: TimeMark,
        bytes: Int,
        smoothedRtt: Duration,
        idle: Boolean,
    ): Boolean {
        val gap = (now - lastSent).inWholeNanoseconds
        if (idle && now - lastSent > smoothedRtt) reset()
        lastSent = now
        if (gap > 0) {
            ahead = maxOf(0L, ahead - (rate.toDouble() * gap / NANOS).toLong()) // Double: a long gap at a high rate saturates
            if (ahead < datagram) startBurst(now, smoothedRtt)
        }
        ahead += bytes
        if (collecting) {
            sent += bytes
            to = now
            if (sent > base || sent + datagram > maxOf(limit, base)) following = true
        }
        return ahead > base
    }

    private fun startBurst(
        now: TimeMark,
        smoothedRtt: Duration,
    ) {
        ahead = 0
        // packets that are neither acknowledged nor lost (their keys were dropped) must not stop the learning
        if (following && now - to > smoothedRtt * FORGOTTEN) following = false
        collecting = !following
        if (!collecting) return
        if (now - provenAt > smoothedRtt * FRESH) limit = 0
        from = now
        sent = 0
        acknowledged = 0
    }

    /** [bytes] sent at [sentTime] were acknowledged at [now], the ACK's RTT sample being [latestRtt]. */
    fun onAcknowledged(
        sentTime: TimeMark,
        bytes: Int,
        now: TimeMark,
        latestRtt: Duration,
        smoothedRtt: Duration,
    ) {
        onRtt(latestRtt.inWholeNanoseconds, now, smoothedRtt)
        if (sentTime < from || sentTime > to) return
        acknowledged += bytes
        if (!following || acknowledged < sent) return
        following = false
        // half, not all of it: a burst sent in two batches may count as two (the pacing rate of a window that never lost is far
        // above the path's), and both leave only while the limit stands
        if (sent * 2 >= maxOf(limit, base)) provenAt = now
        if (sent + datagram <= maxOf(limit, base)) return // the limit was not used
        if (allowedSince == TimeMark.NEVER && now - waitFrom >= smoothedRtt * wait) allowedSince = now
        val next = minOf(Pacer.MAX_BURST, maxOf(limit, base) * 5 / 4)
        if (allowedSince != TimeMark.NEVER || next < failed) limit = next
    }

    private fun onRtt(
        latest: Long,
        now: TimeMark,
        smoothedRtt: Duration,
    ) {
        if (now - roundAt <= smoothedRtt) {
            if (latest < roundRtt) roundRtt = latest
            return
        }
        lastRoundRtt = roundRtt
        if (roundRtt < lowestRtt) lowestRtt = roundRtt
        roundRtt = latest
        roundAt = now
    }

    /** A packet sent at [sentTime] was declared lost at [now]; [pastBase]: what [onSent] said of it. */
    fun onLost(
        pastBase: Boolean,
        sentTime: TimeMark,
        now: TimeMark,
        smoothedRtt: Duration,
    ) {
        if (sentTime >= from && sentTime <= to) {
            following = false // not acknowledged whole
            collecting = false
        }
        lossesSinceFall++
        if (now != verdictAt) lossesOfVerdict = 0
        verdictAt = now
        lossesOfVerdict++
        if (sentTime > lossAt) { // the packets of one flight are one loss
            lossAt = now
            val queue = if (lowestRtt == Long.MAX_VALUE) 0.0 else rate.toDouble() * (lastRoundRtt - lowestRtt) / NANOS
            lossOfFullQueue = queue >= maxOf(limit, base)
            lowestRtt = lastRoundRtt
        }
        if (lossOfFullQueue) return
        waitFrom = now
        if (!pastBase || (fellAt != TimeMark.NEVER && sentTime <= fellAt)) return
        limitBefore = limit
        failedBefore = failed
        waitBefore = wait
        allowedBefore = allowedSince
        val held = if (allowedSince == TimeMark.NEVER) Duration.ZERO else now - allowedSince
        wait = if (wait == 0 || held > smoothedRtt * LONGEST_WAIT) FIRST_WAIT else minOf(wait * 4, LONGEST_WAIT)
        failed = maxOf(limit, base)
        limit = 0
        allowedSince = TimeMark.NEVER
        fellAt = now
        lossesSinceFall = lossesOfVerdict
    }

    /** A packet declared lost at [declaredAt] was acknowledged after all. */
    fun onSpuriousLoss(
        declaredAt: TimeMark,
        now: TimeMark,
    ) {
        if (fellAt == TimeMark.NEVER || declaredAt < fellAt || --lossesSinceFall > 0) return
        fellAt = TimeMark.NEVER
        failed = failedBefore
        wait = waitBefore
        allowedSince = allowedBefore
        if (limitBefore <= limit) return
        limit = limitBefore
        provenAt = now
    }

    /** What the path took before says nothing any more, nor does it when a loss before turns out spurious. */
    fun reset() {
        limit = 0
        limitBefore = 0
        following = false
        collecting = false
    }

    internal companion object {
        private const val NANOS = 1e9
        const val FIRST_WAIT = 256
        const val LONGEST_WAIT = 1024
        const val FRESH = 64
        private const val FORGOTTEN = 8
    }
}
