// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.TimeMark
import kotlin.time.Duration.Companion.milliseconds

/**
 * Which of the peer's PING-only packets (PING, ACK and PADDING frames, nothing else) are ordinary and which cost a glitch token
 * ([GlitchBucket]). Ordinary are:
 *
 * - [PER_WINDOW] in any [WINDOW]: the two probes of a PTO (RFC 9002 section 6.2.4), both PING-only when nothing is left to resend, and
 *   keep-alives (RFC 9000 section 10.1.2). A time and not a number of round trips: a peer's probe timeout includes our max_ack_delay
 *   however short the RTT is, and a keep-alive interval does not depend on the RTT at all.
 * - one for each ack-eliciting packet of ours that the peer acknowledged. RFC 9000 section 13.2.4: "a receiver that sends only
 *   non-ack-eliciting packets, such as ACK frames, might not receive an acknowledgment for a long period of time. ... In such a case, a
 *   receiver could send a PING or other small ack-eliciting frame occasionally". quic-go adds one to every 20th such packet, ngtcp2 to
 *   one per RTT, picoquic to one per four RTTs, so at a high rate many of them come within one RTT. The number of our packets bounds
 *   them, not the peer: an ACK frame that repeats what was acknowledged, or that acknowledges our own ACK-only packets, buys none.
 *
 * What is acknowledged and not used is kept, up to [CREDIT], for acknowledgements that overtook each other: the late ones acknowledge
 * nothing new.
 */
internal class PingAllowance {
    private var windowStart: TimeMark = TimeMark.NEVER
    private var inWindow = 0
    private var credit = 0
    private var counted = 0L

    /**
     * Whether a PING-only packet processed at [now] is ordinary; [acknowledged] is how many ack-eliciting packets of ours the peer
     * acknowledged over the connection's life, this packet's ACK frames included.
     */
    fun covers(
        now: TimeMark,
        acknowledged: Long,
    ): Boolean {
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
        /** The default max_ack_delay (RFC 9000 section 18.2), which every probe timeout of a confirmed connection includes. */
        val WINDOW = 25.milliseconds
        const val PER_WINDOW = 2
        const val CREDIT = 64

        /**
         * A PING-only packet of at least this many bytes is padded to probe the path, for its MTU (RFC 9000 section 14.4) or for more
         * bandwidth, and costs no token: it takes from its sender what a packet of data does.
         */
        const val PADDED_PROBE = 1200
    }
}
