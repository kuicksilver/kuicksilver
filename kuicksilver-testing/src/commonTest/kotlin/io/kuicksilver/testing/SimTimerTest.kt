// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.tls.TlsIdentity
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds

/** [SimTimer] and the simulator's runs with it ([Simulator.useTimers]): waits in whole milliseconds, late by the seed. */
@OptIn(ExperimentalKuicksilverApi::class)
class SimTimerTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        SimScenario.defaultTls =
            { SimScenario.nullTls(TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())) }
    }

    private val t0 = TimeMark(3_000_000_000L)

    @Test fun aWaitIsRoundedUpToAWholeMillisecond() {
        val waits = listOf(1.nanoseconds to 1, 50.microseconds to 1, 1.milliseconds to 1, 1001.microseconds to 2, 7.milliseconds to 7)
        for ((wait, fires) in waits) {
            val timer = SimTimer(TimerModel(), Random(1))
            timer.update(t0 + wait, t0)
            assertEquals(t0 + fires.milliseconds, timer.wake, "a wait of $wait")
        }
    }

    @Test fun aLaterDeadlineKeepsTheTimerAndAnEarlierOneArmsItAgain() {
        val timer = SimTimer(TimerModel(), Random(1))
        timer.update(t0 + 5.milliseconds, t0)
        timer.update(t0 + 9.milliseconds, t0 + 1.milliseconds)
        assertEquals(t0 + 5.milliseconds, timer.wake, "the loop leaves the timer it has")
        timer.update(t0 + 2500.microseconds, t0 + 1.milliseconds)
        assertEquals(t0 + 3.milliseconds, timer.wake, "1.5 ms from 1 ms on, rounded up to 2 ms")
        assertFalse(timer.fired(t0 + 2999.microseconds))
        assertTrue(timer.fired(t0 + 3.milliseconds))
        assertFalse(timer.fired(t0 + 4.milliseconds), "disarmed")
        timer.update(TimeMark.NEVER, t0 + 4.milliseconds)
        assertEquals(TimeMark.NEVER, timer.wake)
    }

    @Test fun aDeadlineAlreadyDueIsServedByTheNextRound() {
        val timer = SimTimer(TimerModel(lateUpTo = 16.milliseconds), Random(1))
        timer.update(t0, t0)
        assertEquals(t0 + SimTimer.DUE_NOW, timer.wake, "no timer is involved, so none is late")
    }

    @Test fun theLatenessStaysInItsRangeAndFollowsTheSeed() {
        fun wakes(seed: Int): List<Duration> {
            val timer = SimTimer(TimerModel(lateUpTo = 16.milliseconds), Random(seed))
            return List(200) {
                timer.fired(TimeMark.NEVER - 1.nanoseconds)
                timer.update(t0 + 50.microseconds, t0)
                timer.wake - t0
            }
        }
        val a = wakes(1)
        assertTrue(a.all { it >= 1.milliseconds && it < 17.milliseconds }, "$a")
        assertTrue(a.max() - a.min() > 10.milliseconds, "spread over the range: ${a.min()} to ${a.max()}")
        assertEquals(a, wakes(1), "the same seed, the same times")
        assertNotEquals(a, wakes(2))
    }

    @Test fun negative_aModelWithoutATimeUnitIsRefused() {
        assertFailsWith<IllegalArgumentException> { TimerModel(granularity = Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { TimerModel(lateUpTo = (-1).milliseconds) }
    }

    private fun transfer(
        seed: Long,
        timers: TimerModel?,
    ): SimResult =
        Simulator(seed, LinkParams(delay = 10.milliseconds, bandwidthBitsPerSecond = 50_000_000L, lossRate = 0.01)).use { sim ->
            timers?.let { sim.useTimers(it) }
            SimScenario.transfer(sim, 2 shl 20)
        }

    /**
     * A lossy transfer whose endpoints are polled only when their loops would be: it ends, with every byte and no invariant broken, and
     * the same seed gives the same run.
     */
    @Test fun aTransferWithLateTimersEndsAndRepeats() {
        for (timers in listOf(TimerModel(), TimerModel(lateUpTo = 16.milliseconds))) {
            for (seed in 1L..3L) {
                val a = transfer(seed, timers)
                assertTrue(a.finished && a.violations.isEmpty(), "seed $seed: finished ${a.finished}, ${a.violations}")
                assertEquals(a.traceHash, transfer(seed, timers).traceHash, "seed $seed")
            }
        }
        assertNotEquals(transfer(1, null).traceHash, transfer(1, TimerModel(lateUpTo = 16.milliseconds)).traceHash, "the timers are used")
    }
}
