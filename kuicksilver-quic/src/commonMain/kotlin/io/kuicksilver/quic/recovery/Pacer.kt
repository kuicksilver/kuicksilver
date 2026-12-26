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
 * - More only while data waits for the pacer itself ([holdsData]), so that a timer that fires late costs no rate: a coroutine
 *   timer rounds a wait up to whole milliseconds and comes some more late, 15.6 ms with a coarse system tick, while at 100 Mbit/s
 *   a quantum lasts 1 ms. The time past the promised one is credited too, up to the initial window on any path, and above it
 *   under the section's MAY for "A sender with knowledge that the network path to the receiver can absorb larger bursts": up to
 *   what the rate sends in 16 ms, a quarter of what the path is known to carry and [MAX_BURST]. The path is known to carry
 *   the smaller of the window and the bytes it acknowledged after its first RTT sample; that count starts at 0 again after
 *   idle, after persistent congestion and on a new path (which has a pacer of its own).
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

    /** Bytes the path acknowledged since its start, its last idle time and its last persistent congestion. */
    private var acknowledged = 0L
    private var lastSent: TimeMark = TimeMark.NEVER

    /** The bytes that may leave at one instant, at most: the bucket's size, and what one poll sends. [datagram]: the path's size. */
    fun burst(
        cc: CongestionController,
        smoothedRtt: Duration,
        datagram: Int,
    ): Long {
        val quantum = maxOf(cc.sendQuantum, datagram).toLong()
        if (!holdsData) return quantum
        val initial = minOf(10L * datagram, maxOf(14_720L, 2L * datagram), MAX_BURST) // RFC 9002 section 7.2
        val known = minOf(cc.cwnd, acknowledged) / KNOWN_SHARE
        if (known <= initial) return maxOf(quantum, initial)
        return maxOf(quantum, initial, minOf(known, cc.pacingRate(smoothedRtt) / LATENESS_PER_SECOND, MAX_BURST))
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
        refill(now, cc, smoothedRtt, burst(cc, smoothedRtt, datagram))
        if (credit >= bytes) return TimeMark.NEVER
        val rate = cc.pacingRate(smoothedRtt).coerceIn(1L, MAX_RATE)
        // rounded up: at a rate that refills the missing bytes within a nanosecond the time must still lie after now, or the
        // caller is asked to come back at once and finds the same bucket (no time passed, nothing refilled)
        return now + (((bytes - credit) * 1_000_000_000L + rate - 1) / rate).nanoseconds
    }

    /** A packet of [bytes] that counts in flight left at [now]. */
    fun onSent(
        now: TimeMark,
        bytes: Int,
        smoothedRtt: Duration,
    ) {
        // nothing left for a whole RTT although the pacer held nothing: the path was idle, what it carried before proves nothing
        if (!holdsData && lastSent != TimeMark.NEVER && now - lastSent > smoothedRtt) acknowledged = 0
        lastSent = now
        if (credit < 0) credit = 0
        credit -= bytes
        if (credit < 0) credit = 0
    }

    /** The path's peer acknowledged [bytes] of it; counted once the path has an RTT sample (the caller's check). */
    fun onAcknowledged(bytes: Int) {
        acknowledged += bytes
    }

    /** Persistent congestion (RFC 9002 section 7.6.2): the window starts over, and so does what is known of the path. */
    fun onPersistentCongestion() {
        acknowledged = 0
    }

    internal companion object {
        /** 2^62 bytes a second, far past any link: the refill arithmetic (missing x 10^9 + rate) stays inside a Long. */
        private const val MAX_RATE: Long = 1L shl 62

        /** The largest burst above the initial window: 64 KiB, as ngtcp2's largest send quantum. */
        const val MAX_BURST: Long = 65_536L

        /** A burst above the initial window is at most this share, a quarter, of what the path is known to carry in one RTT (picoquic's share). */
        const val KNOWN_SHARE = 4

        /** One second over the lateness made up for above the initial window: 16 ms, one tick of a 64 Hz system timer. */
        private const val LATENESS_PER_SECOND = 62L
    }
}
