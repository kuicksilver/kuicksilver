// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.TimeMark
import kotlin.time.Duration.Companion.milliseconds

/**
 * Which of the peer's PING-only packets (PING, ACK and PADDING frames, nothing else) are ordinary and which cost a glitch token
 * ([GlitchBucket]). Ordinary are:
 *
 * - [PER_WINDOW] in a [WINDOW], which starts at the first PING-only packet after the last one ended (so three can pass within its length
 *   across an edge): the two probes of a PTO (RFC 9002 section 6.2.4), both PING-only when nothing is left to resend, and keep-alives
 *   (RFC 9000 section 10.1.2). A time and not a number of round trips: a peer's probe timeout includes our max_ack_delay however short
 *   the RTT is, and a keep-alive interval does not depend on the RTT at all.
 * - one for each ack-eliciting packet of ours that the peer acknowledged. RFC 9000 section 13.2.4: "a receiver that sends only
 *   non-ack-eliciting packets, such as ACK frames, might not receive an acknowledgment for a long period of time. ... In such a case, a
 *   receiver could send a PING or other small ack-eliciting frame occasionally". quic-go adds one to every 20th such packet, ngtcp2 to
 *   one per RTT, picoquic to one per four RTTs, so at a high rate many of them come within one RTT. The number of our packets bounds
 *   them, not the peer: an ACK frame that repeats what was acknowledged, or that acknowledges our own ACK-only packets, buys none. Nor
 *   does a late ACK of a packet we declared lost.
 * - QUIC packets padded to [PADDED_PROBE] bytes or more, which probe the path for its MTU (section 14.4) or for more bandwidth: an
 *   allowance of their own ([PacedAllowance]), [PADDED_BURST] at once and [PADDED_PER_SECOND] over time. An MTU search takes some
 *   dozens (quic-go one per five RTTs, ngtcp2 three for each of a few sizes, ours three per size), a burst that probes for bandwidth
 *   what the path holds for a few RTTs (picoquic fills the time an application leaves idle, on request): here 20 MB.
 *
 * What is acknowledged and not used is kept, up to [CREDIT], for acknowledgements that overtook each other: the late ones acknowledge
 * nothing new.
 */
internal class PingAllowance {
    private var windowStart: TimeMark = TimeMark.NEVER
    private var inWindow = 0
    private var credit = 0
    private var counted = 0L
    private var padded: PacedAllowance? = null

    /**
     * Whether a PING-only packet of [size] bytes processed at [now] is ordinary; [acknowledged] is how many ack-eliciting packets of ours
     * the peer acknowledged over the connection's life, this packet's ACK frames included.
     */
    fun covers(
        now: TimeMark,
        acknowledged: Long,
        size: Int = 0,
    ): Boolean {
        if (size >= PADDED_PROBE) {
            return (padded ?: PacedAllowance(PADDED_PER_SECOND, PADDED_BURST).also { padded = it }).excess(now) == 0
        }
        credit = minOf(CREDIT.toLong(), credit + (acknowledged - counted)).toInt()
        counted = acknowledged
        if (windowStart == TimeMark.NEVER || now - windowStart >= WINDOW) {
            windowStart = now
            inWindow = 0
        }
        if (inWindow < PER_WINDOW) {
            inWindow++
            return true
        }
        if (credit == 0) return false
        credit--
        return true
    }

    companion object {
        /**
         * The default max_ack_delay (RFC 9000 section 18.2), which every probe timeout of a confirmed connection includes unless our
         * configuration announces a shorter one. A peer's probe timeouts back off while nothing is acknowledged, so the pairs that come
         * faster then are few.
         */
        val WINDOW = 25.milliseconds
        const val PER_WINDOW = 2
        const val CREDIT = 64

        /** The size of the QUIC packet, not of its datagram, from which a PING-only packet counts as a probe of the path. */
        const val PADDED_PROBE = 1200
        const val PADDED_BURST = 16_384
        const val PADDED_PER_SECOND = 4096
    }
}
