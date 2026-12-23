// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.TimeMark
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/** Deadlines of a connection besides loss detection: handshake, idle, keep-alive and the closing period (RFC 9000 section 10). */
internal class Timers {
    var handshakeDeadline: TimeMark? = null
    var lastActivity: TimeMark = TimeMark(0)
    var lastAckElicitingSent: TimeMark = TimeMark.NEVER
    var closeDeadline: TimeMark? = null

    /** The PTO [closeDeadline] was set from (3 x it, RFC 9000 section 10.2); the leak sentinel checks a period against it. */
    var closePto: Duration? = null

    /** Set when [closeDeadline] ended the connection: how long after the deadline its timer ran (the loop's own lateness). */
    var closedLateBy: Duration? = null
    var lastCloseSent: TimeMark? = null
    var keepAlivePending: Boolean = false

    /** When a sender blocked by flow control repeats its DATA_BLOCKED / STREAM_DATA_BLOCKED; NEVER while not blocked. */
    var blockedRepeatAt: TimeMark = TimeMark.NEVER
    var blockedRepeats: Int = 0
    var blockedEpochSeen: Int = 0

    /**
     * The deadline [blockedRepeatAt] stopped at with nothing to repeat (no writer waited, or the handshake was not confirmed
     * yet); NEVER while it runs. A block at the same limit goes on from it.
     */
    var blockedPausedAt: TimeMark = TimeMark.NEVER

    /** Set by the first ack-eliciting send after a receipt; RFC 9000 section 10.1 lets only that send restart the idle timer. */
    var ackElicitingSentSinceReceive: Boolean = false

    /**
     * The device slept for [time], which the clock of the marks did not count (`EndpointLoop.noticeSleep`): what the idle and
     * the keep-alive timer count from moves back by as much, so the time asleep is time without a packet for them, as it was
     * for the peer (RFC 9000 section 10.1). No other deadline moves.
     */
    fun onSlept(time: Duration) {
        lastActivity -= time
        if (lastAckElicitingSent != TimeMark.NEVER) lastAckElicitingSent -= time
    }

    /** Effective idle timeout: the smaller of both peers' values, never below 3 x PTO (RFC 9000 section 10.1); INFINITE when neither side set one. */
    fun effectiveIdle(
        local: Duration,
        peerMs: Long,
        pto: Duration,
    ): Duration {
        val peer = peerMs.milliseconds // ZERO when the peer sent none
        val base =
            when {
                local == Duration.ZERO && peerMs <= 0 -> return Duration.INFINITE

                local == Duration.ZERO -> peer

                peerMs <= 0 -> local

                local <
                    peer -> local

                else -> peer
            }
        val floor = pto * 3
        return if (base > floor) base else floor
    }
}
