// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.TimeMark

/**
 * How many of the peer's flow-control frames are free and how many cost a glitch token ([GlitchBucket]; RFC 9000 section 21.9). Counted
 * are the blocked reports, every MAX_STREAMS, and a MAX_DATA or MAX_STREAM_DATA that raises its limit by little or nothing. Free are:
 *
 * - one for each step the connection made (`StreamManager.progress`): a STREAM frame of ours with a fair amount of new bytes or the last
 *   of a message, which a receiver may credit at once (msquic does beside an ACK); a limit we raised, which the peer may report to have
 *   used up (section 4.1); a stream opened, which makes a MAX_STREAMS due when it closes. A stream the peer opens costs it a frame and
 *   one of the streams we allow, and buys one frame here; the other steps are ours to make. quic-go 0.66 sends a MAX_STREAMS for every
 *   stream that closes, the newest first, so in a batch only one raises the limit. What is not used is kept, up to [CREDIT] or as many
 *   as streams are open, whichever is more: all of them may close together.
 * - [BURST] at once and [PER_SECOND] over time besides, for what no step of ours explains: frames sent again after a loss that was none
 *   (section 13.3), a STREAMS_BLOCKED for each stream the peer could not open, quiche's repeated DATA_BLOCKED.
 */
internal class ControlAllowance {
    private val paced = PacedAllowance(PER_SECOND, BURST)
    private var credit = 0
    private var counted = 0L

    /** How many of [n] frames processed at [now] are beyond the allowance, after [progress] steps in all and with [open] streams open. */
    fun excess(
        now: TimeMark,
        n: Int,
        progress: Long,
        open: Int,
    ): Int {
        // a rejected 0-RTT takes the streams it opened back: nothing is gained then
        val gained = minOf(maxOf(CREDIT, open).toLong(), credit + maxOf(0L, progress - counted)).toInt()
        credit = maxOf(credit, gained) // the streams may be closed before their frames arrive: the bound takes nothing back
        counted = progress
        val paid = minOf(n, credit)
        credit -= paid
        return if (paid == n) 0 else paced.excess(now, n - paid)
    }

    companion object {
        const val CREDIT = 16_384
        const val BURST = 16_384
        const val PER_SECOND = 4096
    }
}
