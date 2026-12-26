// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.Bbr
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.TimeMark
import kotlin.time.Duration
import kotlin.time.Duration.Companion.nanoseconds

/**
 * Token-bucket pacing at the controller's rate (RFC 9002 section 7.7: "A sender SHOULD pace sending of all in-flight packets";
 * "Senders MUST either use pacing or limit such bursts"), at every smoothed RTT. How much the bucket holds ([burst]):
 *
 * - [CongestionController.sendQuantum], but always one full datagram: for [io.kuicksilver.quic.NewReno] and
 *   [io.kuicksilver.quic.Cubic] the initial window ("Senders SHOULD limit bursts to the initial congestion window"), for [Bbr]
 *   its own quantum (draft-ietf-ccwg-bbr section 5.6.3). This is all that a pause leaves: at the start, after idle, after a wait
 *   for data or for the window.
 * - More only while data waits for the pacer itself ([holdsData]), to make up for a timer that fires late: a coroutine timer rounds
 *   a wait up to whole milliseconds and comes some more late, 15.6 ms with a coarse system tick, while at 100 Mbit/s a quantum
 *   lasts 1 ms, and what the bucket cannot hold of a wait is rate lost. The time past the promised one is credited too, up to the
 *   initial window on any path, and above it under the section's MAY for "A sender with knowledge that the network path to the
 *   receiver can absorb larger bursts": up to the burst the path has shown to take whole ([BurstLimit]), what the rate sends in 8
 *   ms, a quarter of the window and [MAX_BURST]. A timer later than 8 ms, or a path that takes no larger burst, still costs rate.
 *
 * That goes beyond the peers. quic-go allows 2 ms of the rate at any time; ngtcp2 at most 1 ms of it and 64 KiB, and makes a late
 * timer good by shortening the waits after it, each by half at most, never by a larger burst; picoquic a quarter of the window, but no
 * more than 16 datagrams after slow start. Hence a limit that the path's own bursts have to earn.
 *
 * The bucket never holds more than that, so over any time t the sender sends at most rate x t plus one [burst].
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class Pacer {
    private var credit: Long = -1 // bytes that may be sent now; -1 = full burst on first use
    private var lastRefill: TimeMark = TimeMark(0)

    /**
     * The last poll ended with data and window left, held back by the pacer alone: until the next one, passing time is a late
     * timer and not a pause of the application, the peer or the window.
     */
    var holdsData: Boolean = false

    /** What the path is known to take above the initial window; made when that first comes into question, so an idle connection has none. */
    private var limit: BurstLimit? = null

    /**
     * The bytes that may leave at one instant, at most: the bucket's size, and what one poll sends at [now]. [datagram]: the path's
     * size.
     */
    fun burst(
        cc: CongestionController,
        smoothedRtt: Duration,
        datagram: Int,
        now: TimeMark,
    ): Long {
        val quantum = maxOf(cc.sendQuantum, datagram).toLong()
        if (!holdsData) return quantum
        val initial = minOf(10L * datagram, maxOf(14_720L, 2L * datagram), MAX_BURST) // RFC 9002 section 7.2
        val base = maxOf(quantum, initial)
        val rate = cc.pacingRate(smoothedRtt).coerceIn(1L, MAX_RATE)
        val room = minOf(cc.cwnd / WINDOW_SHARE, rate / LATENESS_PER_SECOND, MAX_BURST)
        if (room <= base && limit == null) return base
        val known = (limit ?: BurstLimit().also { limit = it }).bytes(now, smoothedRtt, base, rate, datagram)
        return maxOf(base, minOf(room, known))
    }

    private fun refill(
        now: TimeMark,
        cc: CongestionController,
        srtt: Duration,
        burst: Long,
    ) {
        if (credit < 0) {
            credit = burst
            lastRefill = now
            return
        }
        if (credit > burst) credit = burst // saved while data was held; a pause does not keep it
        val elapsed = (now - lastRefill).inWholeNanoseconds
        if (elapsed <= 0) return
        val rate = cc.pacingRate(srtt).coerceIn(1L, MAX_RATE)
        // past the time that fills the bucket it is simply full: rate x elapsed would overflow after a long gap (a minute at
        // 100 MB/s, 10 Gbit/s x 7.4 s), and a refill that came out negative left the sender waiting for credit that never came
        val missing = burst - credit
        if (missing <= 0 || elapsed >= (missing * 1_000_000_000L + rate - 1) / rate) {
            credit = burst
            lastRefill = now
            return
        }
        val add = rate * elapsed / 1_000_000_000L // elapsed < the fill time: at most missing x 10^9 + rate, no overflow
        if (add <= 0) return // too little time for a whole byte: keep accumulating from lastRefill (no truncation drift)
        credit = minOf(burst, credit + add)
        lastRefill = now
    }

    /** When [bytes], at most [burst], may leave on a path of [datagram]-byte datagrams: null for now, else the time the bucket holds enough credit. */
    fun nextSendTime(
        now: TimeMark,
        bytes: Int,
        cc: CongestionController,
        smoothedRtt: Duration,
        datagram: Int = bytes,
    ): TimeMark {
        refill(now, cc, smoothedRtt, burst(cc, smoothedRtt, datagram, now))
        if (credit >= bytes) return TimeMark.NEVER
        val rate = cc.pacingRate(smoothedRtt).coerceIn(1L, MAX_RATE)
        // rounded up: at a rate that refills the missing bytes within a nanosecond the time must still lie after now, or the
        // caller is asked to come back at once and finds the same bucket (no time passed, nothing refilled)
        return now + (((bytes - credit) * 1_000_000_000L + rate - 1) / rate).nanoseconds
    }

    /** A packet of [bytes] that counts in flight left at [now]; true when it went past the initial window of a burst ([onLost]). */
    fun onSent(
        now: TimeMark,
        bytes: Int,
        smoothedRtt: Duration,
    ): Boolean {
        if (credit < 0) credit = 0
        credit -= bytes
        if (credit < 0) credit = 0
        return limit?.onSent(now, bytes, smoothedRtt, idle = !holdsData) ?: false
    }

    /** The path's peer acknowledged [bytes] sent at [sentTime], at [now]; [latestRtt]: the ACK's RTT sample. */
    fun onAcknowledged(
        sentTime: TimeMark,
        bytes: Int,
        now: TimeMark,
        latestRtt: Duration,
        smoothedRtt: Duration,
    ) {
        limit?.onAcknowledged(sentTime, bytes, now, latestRtt, smoothedRtt)
    }

    /** A packet sent at [sentTime] was declared lost at [now]; [pastBase]: what [onSent] said of it. */
    fun onLost(
        pastBase: Boolean,
        sentTime: TimeMark,
        now: TimeMark,
        smoothedRtt: Duration,
    ) {
        limit?.onLost(pastBase, sentTime, now, smoothedRtt)
    }

    /** A packet declared lost at [declaredAt] was acknowledged after all. */
    fun onSpuriousLoss(
        declaredAt: TimeMark,
        now: TimeMark,
    ) {
        limit?.onSpuriousLoss(declaredAt, now)
    }

    /** Persistent congestion (RFC 9002 section 7.6.2): the window starts over, and so does what is known of the path. */
    fun onPersistentCongestion() {
        limit?.reset()
    }

    internal companion object {
        /** 2^62 bytes a second, far past any link: the refill arithmetic (missing x 10^9 + rate) stays inside a Long. */
        private const val MAX_RATE: Long = 1L shl 62

        /** The largest burst above the initial window: 64 KiB, as ngtcp2's largest send quantum. */
        const val MAX_BURST: Long = 65_536L

        /** A burst above the initial window is at most this share, a quarter, of the window (picoquic's share). */
        private const val WINDOW_SHARE = 4

        /**
         * One second over the lateness made up for above the initial window: 8 ms. Half a tick of a 64 Hz system timer, as much as one
         * comes late on average; 16 ms gained little over it (BBR 47 against 46 Mbit/s of 50).
         */
        private const val LATENESS_PER_SECOND = 125L
    }
}
