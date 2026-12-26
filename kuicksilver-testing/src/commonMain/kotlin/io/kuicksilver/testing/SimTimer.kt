// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.kuicksilver.quic.TimeMark
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds

/**
 * How the timers of a simulated endpoint fire when they are not exact, as `EndpointLoop`'s do on a real clock: a wait is rounded up
 * to a whole [granularity] (kotlinx-coroutines waits whole milliseconds), and the timer fires up to [lateUpTo] later still (the
 * scheduler, a system tick of 15.6 ms), drawn evenly from the simulator's seed. An endpoint is then polled only when its loop
 * would: after a datagram, its timer or its application's work, not at every event of the other side.
 */
internal class TimerModel(
    val granularity: Duration = 1.milliseconds,
    val lateUpTo: Duration = Duration.ZERO,
) {
    init {
        require(granularity.isPositive() && !lateUpTo.isNegative()) { "granularity $granularity, late up to $lateUpTo" }
    }
}

/** The one timer of a simulated endpoint loop under a [TimerModel]: armed for the earliest deadline, it fires when the model says. */
internal class SimTimer(
    private val model: TimerModel,
    private val random: Random,
) {
    private var head: TimeMark = TimeMark.NEVER

    /** When it fires next; [TimeMark.NEVER]: not armed. */
    var wake: TimeMark = TimeMark.NEVER
        private set

    /** The timer fires at or before [now]: it is disarmed, and the caller runs what is due and then calls [update]. */
    fun fired(now: TimeMark): Boolean {
        if (wake > now) return false
        wake = TimeMark.NEVER
        head = TimeMark.NEVER
        return true
    }

    /**
     * The endpoint was polled and its earliest deadline is [next] now: an earlier one than the timer waits for arms it again. A later
     * one does not, as in the loop: the timer fires at the old time, finds nothing due and is armed then.
     */
    fun update(
        next: TimeMark,
        now: TimeMark,
    ) {
        if (wake == TimeMark.NEVER || next < head) wake = wakeFor(next, now)
        head = next
    }

    private fun wakeFor(
        deadline: TimeMark,
        now: TimeMark,
    ): TimeMark {
        if (deadline == TimeMark.NEVER) return deadline
        val wait = (deadline - now).inWholeNanoseconds
        if (wait <= 0) return now + DUE_NOW // no timer: the loop goes round once more
        val unit = model.granularity.inWholeNanoseconds
        val late = model.lateUpTo.inWholeNanoseconds
        return now + ((wait + unit - 1) / unit * unit + (if (late > 0) random.nextLong(late) else 0L)).nanoseconds
    }

    internal companion object {
        /** What one more round of the loop takes when a deadline is due already. */
        val DUE_NOW: Duration = 5.microseconds
    }
}
