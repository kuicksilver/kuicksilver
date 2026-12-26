// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Bbr
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.quicConfig
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Bulk and paced transfers whose endpoints' timers fire late, as real ones do ([TimerModel]), and whose ACKs come in batches (Wi-Fi, a
 * receiver's GRO): the pacer (RFC 9002 section 7.7) must not lose most of the rate to the lateness, nor make it good by bursts above its
 * bound or above what the path's buffer takes.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class LateTimerScenarioTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
    }

    private val controllers: List<Pair<String, () -> CongestionController>> =
        listOf("NewReno" to { NewReno() }, "CUBIC" to { Cubic() }, "BBR" to { Bbr() })

    private val upToOneMsLate = TimerModel(lateUpTo = 1.milliseconds)
    private val coarseTick = TimerModel(lateUpTo = 16.milliseconds)

    private fun net(
        seed: Long,
        rate: Long,
        rtt: Duration,
        ackBatch: Duration,
        timers: TimerModel,
        buffer: Long = rate / 8 * rtt.inWholeMilliseconds / 1000,
    ) = SharedBottleneck(
        seed = seed,
        data = LinkParams(delay = rtt / 2, bandwidthBitsPerSecond = rate, queueLimitBytes = buffer),
        acks = LinkParams(delay = rtt / 2),
        timers = timers,
    ).also { it.s2c.aggregation = ackBatch }

    /** 300 Mbit/s, 20 ms, ACKs in 4 ms batches, a timer of whole milliseconds up to 1 ms late: 84 Mbit/s with NewReno and CUBIC, 53 with BBR. */
    @Test fun aLateTimerAndBatchedAcksLeaveTheRateAtTheLinks() {
        val rate = 300_000_000L
        for ((name, cc) in controllers) {
            val net = net(1, rate, 20.milliseconds, 4.milliseconds, upToOneMsLate)
            val flow = net.addFlow(quicConfig { congestionController = cc })
            net.run(3.seconds)
            net.mark()
            net.run(2.seconds)
            val got = net.goodputBits(flow, 2.seconds)
            println("$name: ${got / 1000} kbit/s, largest burst ${flow.largestBurst}")
            assertTrue(got > rate * 8 / 10, "$name: ${got / 1000} kbit/s of ${rate / 1000}")
            assertTrue(flow.largestBurst <= LARGEST_BURST, "$name: ${flow.largestBurst} bytes at once")
        }
    }

    /** 50 Mbit/s, 40 ms, a coarse system tick: 22 Mbit/s with NewReno and CUBIC, 2 with BBR, whose quantum follows its falling estimate. */
    @Test fun aCoarseSystemTickDoesNotHalveTheRate() {
        val rate = 50_000_000L
        for ((name, cc) in controllers) {
            val net = net(2, rate, 40.milliseconds, 8.milliseconds, coarseTick)
            val flow = net.addFlow(quicConfig { congestionController = cc })
            net.run(4.seconds)
            net.mark()
            net.run(6.seconds)
            val got = net.goodputBits(flow, 6.seconds)
            println("$name: ${got / 1000} kbit/s, largest burst ${flow.largestBurst}")
            assertTrue(got > rate * 8 / 10, "$name: ${got / 1000} kbit/s of ${rate / 1000}")
            assertTrue(flow.largestBurst <= LARGEST_BURST, "$name: ${flow.largestBurst} bytes at once")
        }
    }

    /**
     * BBR's estimate and its send quantum lowered each other for as long as the timers came late: 46 Mbit/s, then 15 after 15 s, 10
     * after 40 s, with no end. The last 5 s of 40 bring what the first after the start did.
     */
    @Test fun bbrDoesNotDecayWithLateTimers() {
        val rate = 50_000_000L
        val net = net(3, rate, 40.milliseconds, 8.milliseconds, upToOneMsLate)
        val flow = net.addFlow(quicConfig { congestionController = { Bbr() } })
        val per5s =
            List(8) {
                net.mark()
                net.run(5.seconds)
                net.goodputBits(flow, 5.seconds)
            }
        println("BBR per 5 s: ${per5s.map { it / 1000 }} kbit/s")
        assertTrue(per5s.drop(1).all { it > rate * 8 / 10 }, "per 5 s: $per5s")
        assertTrue(per5s.last() > per5s[1] * 95 / 100, "no decay: $per5s")
    }

    /**
     * 300 Mbit/s behind a queue of 16 kB: the window of a round trip fits, a burst of 18 kB does not. Taking the acknowledged window for
     * "knowledge that the network path to the receiver can absorb larger bursts" lost packets at every other late timer: 158 Mbit/s with
     * CUBIC, 155 with NewReno and 146 with BBR, against 263, 222 and 230 in bursts of the initial window.
     */
    @Test fun aBufferSmallerThanTheBurstsIsNotOverrun() {
        val rate = 300_000_000L
        for ((name, cc) in controllers) {
            val net = net(1, rate, 20.milliseconds, Duration.ZERO, coarseTick, buffer = 16_000)
            val flow = net.addFlow(quicConfig { congestionController = cc })
            net.run(6.seconds)
            net.mark()
            net.run(12.seconds)
            val got = net.goodputBits(flow, 12.seconds)
            println("$name, 16 kB: ${got / 1000} kbit/s, largest burst ${flow.largestBurst}")
            assertTrue(got > rate * 55 / 100, "$name: ${got / 1000} kbit/s of ${rate / 1000}")
        }
    }

    /**
     * RFC 9002 section 7.8: "When bytes in flight is smaller than the congestion window and sending is not pacing limited, the congestion
     * window is underutilized". An application that writes 60 kB every 40 ms has never more than that in flight; each burst waits for the
     * pacer, and each ACK then grew the window: 2.2 MB after 10 s, all of it free to go at the application's next bulk write.
     */
    @Test fun aSteadyWriterPacedBurstByBurstDoesNotGrowTheWindow() {
        for ((name, cc) in controllers.take(2)) {
            var controller: CongestionController? = null
            val net = net(4, 50_000_000L, 40.milliseconds, 100.microseconds, upToOneMsLate)
            val flow = net.addFlow(quicConfig { congestionController = { cc().also { if (controller == null) controller = it } } })
            flow.budget = 0
            net.run(200.milliseconds)
            var largest = 0L
            repeat(250) {
                flow.budget = 60_000
                repeat(8) {
                    net.run(5.milliseconds)
                    largest = maxOf(largest, controller!!.bytesInFlight)
                }
            }
            val cwnd = controller!!.cwnd
            println("$name: window $cwnd, at most $largest in flight")
            assertTrue(largest > 20_000, "$name: the writer used the path: $largest")
            assertTrue(cwnd < 4 * largest, "$name: window $cwnd with at most $largest in flight")
        }
    }

    /**
     * The bound at the start and after a pause (RFC 9002 section 7.7): the initial window at once, 12 000 bytes, until the path answers. It
     * held before late timers were made up for, too: a guard of that change, which fails when a pause is credited like a late timer.
     */
    @Test fun aPauseLeavesNoLargerBurstThanTheInitialWindow() {
        for ((name, cc) in controllers) {
            val net = net(5, 300_000_000L, 20.milliseconds, 4.milliseconds, coarseTick)
            val flow = net.addFlow(quicConfig { congestionController = cc })
            net.mark()
            net.run(35.milliseconds) // the handshake, and the first data before its first ACK
            assertTrue(flow.largestBurst in 1..12_000, "$name: ${flow.largestBurst} bytes at once at the start")
            net.run(3.seconds)
            flow.paused = true
            net.run(1.seconds)
            net.mark()
            flow.paused = false
            net.run(19.milliseconds)
            println("$name: ${flow.largestBurst} bytes at once after the pause")
            assertTrue(flow.largestBurst in 1..12_000, "$name: ${flow.largestBurst} bytes at once after a pause")
        }
    }

    private companion object {
        /** 64 KiB, and the datagram the rate may add within the 20 us that count as one instant. */
        const val LARGEST_BURST = 65_536L + 1_200
    }
}
