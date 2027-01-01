// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.TimeMark

/**
 * How much of what a peer may honestly repeat is free: [burst] at once and [perSecond] over time. What is beyond costs glitch tokens
 * ([GlitchBucket]; RFC 9000 section 21.9: "treat excessive quantities of any non-productive packets as indicative of
 * an attack").
 */
internal class PacedAllowance(
    perSecond: Int,
    burst: Int,
) {
    private val each = 1_000_000_000L / perSecond
    private val room = each * burst

    /** Until when what was taken so far is paid for, in the nanoseconds of [TimeMark]. */
    private var paidUntil = Long.MIN_VALUE

    /** Takes [n] at [now]; returns how many of them are beyond the allowance. */
    fun excess(
        now: TimeMark,
        n: Int = 1,
    ): Int {
        val from = maxOf(paidUntil, now.nanos)
        val free = minOf(n.toLong(), maxOf(0L, now.nanos + room - from) / each) // none when the clock went back
        paidUntil = from + free * each
        return n - free.toInt()
    }
}
