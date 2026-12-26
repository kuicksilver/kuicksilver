// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.Bbr
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.TimeMark
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalKuicksilverApi::class)
class PacerTest {
    private val t0 = TimeMark(7_000_000_000L)

    /** A datagram sent within the RTT of the test: the path is not idle. */
    private fun Pacer.onSent(
        now: TimeMark,
        bytes: Int,
    ) = onSent(now, bytes, 100.milliseconds)

    @Test fun rateIs125PercentOfCwndPerSrtt() = assertEquals(150_000L, NewReno(1200).pacingRate(100.milliseconds))

    @Test fun burstUpToTenDatagrams() {
        val cc = NewReno(1200)
        val p = Pacer()
        repeat(10) {
            assertEquals(TimeMark.NEVER, p.nextSendTime(t0, 1200, cc, 100.milliseconds), "datagram ${it + 1} of the burst")
            p.onSent(t0, 1200)
        }
        val next = p.nextSendTime(t0, 1200, cc, 100.milliseconds)
        assertNotEquals(TimeMark.NEVER, next)
        assertEquals(t0 + 8.milliseconds, next) // 1200 B at 150 000 B/s
        assertEquals(TimeMark.NEVER, p.nextSendTime(next, 1200, cc, 100.milliseconds))
    }

    /**
     * RFC 9002 section 7.7: "Senders MUST either use pacing or limit such bursts. Senders SHOULD limit bursts to the initial
     * congestion window." Below 1 ms of smoothed RTT NewReno and CUBIC used to be neither paced nor burst-limited: a whole window
     * could leave back to back. They are paced at every RTT now, in bursts of at most the initial window.
     */
    @Test fun windowControllersArePacedBelow1msSrtt() {
        for ((cc, mss) in listOf<Pair<CongestionController, Int>>(NewReno(1200) to 1200, Cubic(1200) to 1200, Cubic(1500) to 1500)) {
            val p = Pacer()
            var n = 0
            while (p.nextSendTime(t0, 1200, cc, 0.5.milliseconds) == TimeMark.NEVER && n < 1000) {
                p.onSent(t0, 1200)
                n++
            }
            val iw = minOf(10 * mss, maxOf(14_720, 2 * mss))
            assertTrue(n * 1200 <= iw, "${cc::class.simpleName}: $n datagrams at once at 0.5 ms")
            val next = p.nextSendTime(t0, 1200, cc, 0.5.milliseconds)
            assertNotEquals(TimeMark.NEVER, next)
            assertTrue(next - t0 < 0.5.milliseconds, "the next datagram follows within the RTT: ${next - t0}")
        }
    }

    @Test fun windowControllersBurstAtMostTheInitialWindow() {
        // RFC 9002 section 7.2: min(10 x 1500, max(14 720, 3000)) = 14 720 < 10 datagrams of 1500 bytes
        assertEquals(14_720, NewReno(1500).sendQuantum)
        assertEquals(14_720, Cubic(1500).sendQuantum)
        assertEquals(12_000, Cubic(1200).sendQuantum)
    }

    /**
     * A bucket last refilled long ago is full, however long ago: rate x elapsed overflowed a Long (here 7.5 MB/s x 2000 s; in
     * the soak 115 MB/s x 80 s, after the loopback's smoothed RTT stayed below 1 ms, unpaced, for minutes and then reached it),
     * the negative refill was dropped without moving the refill time, and the pacer answered "a moment later" forever: the
     * sender stopped until the idle timeout (found by the soak harness on Linux).
     */
    @Test fun bucketRefillsAfterALongGap() {
        val cc = NewReno(1200)
        val p = Pacer()
        repeat(10) {
            p.nextSendTime(t0, 1200, cc, 2.milliseconds)
            p.onSent(t0, 1200)
        }
        assertNotEquals(TimeMark.NEVER, p.nextSendTime(t0, 1200, cc, 2.milliseconds), "the burst is spent")
        val later = t0 + 2000.seconds
        assertEquals(TimeMark.NEVER, p.nextSendTime(later, 1200, cc, 2.milliseconds), "a full bucket after the gap")
        repeat(10) {
            assertEquals(TimeMark.NEVER, p.nextSendTime(later, 1200, cc, 2.milliseconds), "datagram ${it + 1} of the new burst")
            p.onSent(later, 1200)
        }
    }

    @Test fun sendQuantumCapped() {
        assertEquals(12000, NewReno(1200).sendQuantum)
        assertTrue(NewReno(65527).sendQuantum <= 65_536)
    }

    /** A controller with a fixed pacing rate, as a 10 Gbit/s path would give any of them. */
    private class FixedRate(
        private val rate: Long,
        override val cwnd: Long = Long.MAX_VALUE / 4,
        override val sendQuantum: Int = 65_536,
    ) : CongestionController {
        override fun onPacketSent(
            now: TimeMark,
            bytes: Int,
        ) {}

        override fun onAck(
            now: TimeMark,
            sentTime: TimeMark,
            bytes: Int,
            smoothedRtt: Duration,
            appLimited: Boolean,
        ) {}

        override fun onLoss(
            now: TimeMark,
            lostBytes: Int,
            largestLostSentTime: TimeMark,
            persistentCongestion: Boolean,
        ) {}

        override fun onEcnCe(
            now: TimeMark,
            sentTime: TimeMark,
        ) {}

        override fun onMtuUpdate(maxDatagramSize: Int) {}

        override fun onDiscarded(bytes: Int) {}

        override val bytesInFlight: Long = 0

        override fun pacingRate(smoothedRtt: Duration): Long = rate
    }

    private fun drainThenIdle(
        cc: CongestionController,
        idle: Duration,
    ) {
        val p = Pacer()
        var now = t0
        var sent = 0L
        while (p.nextSendTime(now, 1200, cc, 10.milliseconds) == TimeMark.NEVER) {
            p.onSent(now, 1200)
            sent += 1200
        }
        assertTrue(sent <= 65_536 + 1200, "first burst $sent bytes")
        now += idle
        // rate x idle overflows a Long here (1.25e9 B/s x 1e10 ns): the bucket must still refill, to the burst and no more
        var burst = 0L
        while (p.nextSendTime(now, 1200, cc, 10.milliseconds) == TimeMark.NEVER) {
            p.onSent(now, 1200)
            burst += 1200
            assertTrue(burst <= 65_536 + 1200, "the bucket overflowed: $burst bytes at once after $idle idle")
        }
        assertTrue(burst >= 60_000, "after $idle idle only $burst bytes may leave at once: the pacer stalled")
        val next = p.nextSendTime(now, 1200, cc, 10.milliseconds)
        assertTrue(next > now && next <= now + 1.milliseconds, "next send at $next, now $now")
    }

    @Test fun aLongIdleGapAtTenGbitPerSecondRefillsTheBucket() {
        drainThenIdle(FixedRate(1_250_000_000L), 10.seconds) // BBR review: rate x elapsed wrapped negative and never refilled
        drainThenIdle(FixedRate(12_500_000_000L), 100.seconds) // 100 Gbit/s
    }

    @Test fun cubicAfterALongIdleGapSendsAtOnce() {
        val cc = Cubic(1200)
        val p = Pacer()
        p.onSent(t0, 1200)
        assertEquals(TimeMark.NEVER, p.nextSendTime(t0 + 20_000.seconds, 1200, cc, 10.milliseconds))
    }

    @Test fun bbrIsPacedEvenBelow1msSrtt() {
        // BBR review: at 0.2 ms the window-only exemption made BBR's pacing gains do nothing on a LAN
        val cc = Bbr(1200)
        val p = Pacer()
        val srtt = 0.2.milliseconds
        var n = 0
        while (p.nextSendTime(t0, 1200, cc, srtt) == TimeMark.NEVER && n < 1000) {
            p.onSent(t0, 1200)
            n++
        }
        assertTrue(n * 1200 <= cc.sendQuantum + 1200, "$n datagrams at once at 0.2 ms")
        assertNotEquals(TimeMark.NEVER, p.nextSendTime(t0, 1200, cc, srtt))
    }

    /**
     * W3B-16: 1.25 x cwnd x 10^9 / sRTT in Long arithmetic overflowed for a window above about 7.4 GB (cwnd x 5 / 4 x 10^9 past
     * 2^63): the rate came out negative, the pacer took it as 1 byte a second and held the next datagram for hours. A 100 Gbit/s x
     * 1 s path (12.5 GB in flight) on NewReno and on CUBIC, the default controller.
     */
    @Test fun negative_windowControllersPaceAWindowAbove7GB() {
        for (cc in listOf<CongestionController>(NewReno(1200), Cubic(1200))) {
            var t = t0
            while (cc.cwnd < 12_500_000_000L) {
                cc.onPacketSent(t, Int.MAX_VALUE)
                cc.onAck(t + 1.seconds, t, Int.MAX_VALUE, 1.seconds, appLimited = false)
                t += 1.seconds
            } // slow start, one 2 GiB acknowledgment at a time
            val rate = cc.pacingRate(1.seconds)
            assertTrue(rate >= cc.cwnd, "${cc::class.simpleName}: rate $rate for a window of ${cc.cwnd} per second")
            val p = Pacer()
            while (p.nextSendTime(t, 1200, cc, 1.seconds) == TimeMark.NEVER) p.onSent(t, 1200)
            val next = p.nextSendTime(t, 1200, cc, 1.seconds)
            assertTrue(next > t && next <= t + 1.milliseconds, "${cc::class.simpleName}: next datagram at ${next - t} after a full burst")
        }
    }

    /**
     * A refill time below one nanosecond (a window-based rate at a sub-millisecond RTT, here a fixed 2^50 bytes a second) used to round
     * down to "now": the caller came back at once, no time had passed, the bucket was as it was, and so on until the clock
     * moved. The time a datagram may leave is always after now, or it may leave now.
     */
    @Test fun negative_theNextSendTimeIsNeverNow() {
        val cc =
            object : CongestionController by NewReno(1200) {
                override fun pacingRate(smoothedRtt: Duration): Long = 1L shl 50
            }
        val p = Pacer()
        var now = t0
        var waits = 0
        repeat(200) {
            val t = p.nextSendTime(now, 1200, cc, 1.milliseconds)
            if (t == TimeMark.NEVER) {
                p.onSent(now, 1200)
            } else {
                assertTrue(t > now, "wait $waits: asked to come back at $t, which is now")
                waits++
                now = t
                assertEquals(TimeMark.NEVER, p.nextSendTime(now, 1200, cc, 1.milliseconds), "at that time the datagram may leave")
                p.onSent(now, 1200)
            }
        }
        assertTrue(waits > 0, "the burst ran out and the pacer made the sender wait")
    }

    private val rtt = 20.milliseconds

    /** Every datagram the bucket has credit for at [now]; their bytes. */
    private fun sendAll(
        p: Pacer,
        cc: CongestionController,
        now: TimeMark,
        smoothedRtt: Duration = rtt,
    ): Long {
        var sent = 0L
        while (sent < 1_000_000 && p.nextSendTime(now, 1200, cc, smoothedRtt) == TimeMark.NEVER) {
            p.onSent(now, 1200, smoothedRtt)
            sent += 1200
        }
        return sent
    }

    /** A path whose bursts were acknowledged whole until [t0], when the bucket is empty and data is held back by it. */
    private fun knownPath(cc: CongestionController): Pacer {
        val p = Pacer()
        repeat(20) {
            val now = t0 - rtt * (20 - it)
            val sent = sendAll(p, cc, now)
            p.holdsData = true
            p.onAcknowledged(now, sent.toInt(), now + rtt, rtt, rtt)
        }
        sendAll(p, cc, t0)
        return p
    }

    /**
     * A timer promised for 26 us comes after 1 ms: at 45 MB/s the bucket of ten datagrams held 0.26 ms of the rate, and the rest of
     * the wait was lost. With data held by the pacer, on a path known to take it, all of it is there.
     */
    @Test fun aTimerAMillisecondLateCostsNoRateOnAKnownPath() {
        val cc = FixedRate(45_000_000, cwnd = 1_000_000, sendQuantum = 12_000)
        val p = knownPath(cc)
        var now = t0
        var sent = 0L
        repeat(1000) {
            now += 1.milliseconds
            sent += sendAll(p, cc, now)
        }
        assertTrue(sent in 44_900_000..45_000_000, "$sent bytes in one second at 45 MB/s")
    }

    /** What the bucket holds after a wait far longer than it can credit, per bound. */
    @Test fun aLateTimersBurstIsBoundedByTheRateThePathAndTheCap() {
        fun burstAfter(
            rate: Long,
            cwnd: Long,
        ): Long {
            val cc = FixedRate(rate, cwnd, sendQuantum = 12_000)
            return sendAll(knownPath(cc), cc, t0 + 200.milliseconds)
        }
        assertEquals(64_800, burstAfter(100_000_000, 1_000_000), "the cap, 64 KiB, in whole datagrams")
        assertEquals(24_000, burstAfter(100_000_000, 100_000), "a quarter of the window, 25 000")
        assertEquals(15_600, burstAfter(2_000_000, 1_000_000), "8 ms of the rate, 16 000")
        assertEquals(12_000, burstAfter(100_000, 1_000_000), "the initial window")
        assertEquals(12_000, burstAfter(100_000_000, 40_000), "the initial window, above a quarter of the window")
    }

    /** RFC 9002 section 7.7: above the initial window only "with knowledge that the network path to the receiver can absorb larger bursts". */
    @Test fun withoutKnowledgeOfThePathTheBurstIsTheInitialWindow() {
        val cc = FixedRate(100_000_000, sendQuantum = 12_000) // a controller of the application: its window alone proves nothing
        val p = Pacer()
        assertEquals(12_000, sendAll(p, cc, t0), "at the start")
        p.holdsData = true
        assertEquals(12_000, sendAll(p, cc, t0 + 10.milliseconds), "nothing acknowledged yet")
        p.onAcknowledged(t0, 12_000, t0 + rtt, rtt, rtt) // a burst of the start, before the pacer held anything: not followed
        assertEquals(12_000, sendAll(p, cc, t0 + 20.milliseconds))
        p.onAcknowledged(t0 + 10.milliseconds, 12_000, t0 + 30.milliseconds, rtt, rtt)
        assertEquals(14_400, sendAll(p, cc, t0 + 40.milliseconds), "a quarter more than the burst acknowledged whole, in datagrams")
        p.onPersistentCongestion()
        assertEquals(12_000, sendAll(p, cc, t0 + 50.milliseconds), "after persistent congestion")
    }

    /** A burst past the initial window that lost a packet is not sent again; one that lost none within it is. */
    @Test fun aLossPastTheInitialWindowOfABurstEndsTheLargerBursts() {
        val cc = FixedRate(100_000_000, sendQuantum = 12_000)
        val p = knownPath(cc)
        val now = t0 + rtt
        val past =
            List(54) {
                assertEquals(TimeMark.NEVER, p.nextSendTime(now, 1200, cc, rtt))
                p.onSent(now, 1200, rtt)
            }
        assertEquals(List(10) { false } + List(44) { true }, past)
        p.onLost(past[9], now, now + rtt, rtt)
        assertEquals(64_800, sendAll(p, cc, now + rtt))
        p.onLost(past[10], now, now + rtt, rtt)
        assertEquals(12_000, sendAll(p, cc, now + rtt * 2))
        p.onSpuriousLoss(now + rtt, now + rtt * 2)
        p.onSpuriousLoss(now + rtt, now + rtt * 2)
        assertEquals(64_800, sendAll(p, cc, now + rtt * 3), "both were spurious")
    }

    @Test fun anIdlePathIsKnownNoMore() {
        val cc = FixedRate(100_000_000, sendQuantum = 12_000)
        val p = knownPath(cc)
        p.holdsData = false // the application stopped
        assertEquals(12_000, sendAll(p, cc, t0 + 10.seconds), "after idle")
        p.holdsData = true
        assertEquals(12_000, sendAll(p, cc, t0 + 10.seconds + 10.milliseconds), "and until the path answers again")
        // a pause within the RTT is not idle: the knowledge stays, the pause still leaves only the quantum
        val q = knownPath(cc)
        q.holdsData = false
        assertEquals(12_000, sendAll(q, cc, t0 + 10.milliseconds))
        q.holdsData = true
        assertEquals(64_800, sendAll(q, cc, t0 + 20.milliseconds))
    }

    /** A wait of the application, the peer's credit or the window saves nothing above the quantum, whatever a late timer saved before. */
    @Test fun aPauseKeepsNoCreditOfALateTimer() {
        val cc = FixedRate(100_000_000, sendQuantum = 12_000)
        val p = knownPath(cc)
        assertEquals(TimeMark.NEVER, p.nextSendTime(t0 + 5.milliseconds, 1200, cc, rtt), "64 KiB of credit now")
        p.holdsData = false
        assertEquals(12_000, sendAll(p, cc, t0 + 5.milliseconds), "at the same instant")
    }

    /**
     * Whatever the times, the controller's answers and the path's: over any interval at most the rate times it plus one burst, never
     * above 64 KiB, and the bucket never stalls.
     */
    @Test fun anyIntervalCarriesAtMostTheRateAndOneBurst() {
        for (seed in 1..20) {
            val random = kotlin.random.Random(seed)
            val rate = random.nextLong(100_000, 200_000_000)
            val cc = FixedRate(rate, cwnd = random.nextLong(2_400, 2_000_000), sendQuantum = random.nextInt(0, 65_537))
            val p = Pacer()
            var now = t0
            var excess = 0L // the largest over all intervals ending now of (bytes sent - rate x time)
            repeat(2_000) {
                val gap = if (random.nextInt(4) == 0) random.nextLong(30_000_000) else random.nextLong(300_000)
                now += gap.nanoseconds
                excess = maxOf(0L, excess - rate * gap / 1_000_000_000L - 1)
                p.holdsData = random.nextInt(8) != 0
                if (random.nextInt(50) == 0) p.onPersistentCongestion()
                val sent = sendAll(p, cc, now)
                if (random.nextInt(9) != 0) p.onAcknowledged(now, sent.toInt(), now, rtt, rtt) // known at once: the largest bursts
                excess += sent
                assertTrue(excess <= 65_536 + 2_000, "seed $seed: $excess bytes above the rate of $rate")
            }
        }
    }

    /** Whatever a custom controller answers: no division by zero, no overflow, at least a datagram, at most the larger of its quantum and 64 KiB. */
    @Test fun negative_extremeAnswersOfAControllerNeitherStallNorOverflowThePacer() {
        val rates = longArrayOf(Long.MIN_VALUE, -1, 0, 1, 1_000_000, Long.MAX_VALUE / 2, Long.MAX_VALUE)
        val windows = longArrayOf(Long.MIN_VALUE, -1, 0, 1, 1_000_000, Long.MAX_VALUE)
        val quanta = intArrayOf(Int.MIN_VALUE, 0, 1, 12_000, Int.MAX_VALUE)
        val rtts = listOf(Duration.ZERO, 1.milliseconds, 100_000.seconds, Duration.INFINITE)
        for (rate in rates) {
            for (cwnd in windows) {
                for (quantum in quanta) {
                    for (srtt in rtts) {
                        for (datagram in intArrayOf(1200, 65_527)) {
                            val what = "rate $rate, window $cwnd, quantum $quantum, smoothed RTT $srtt, datagram $datagram"
                            val cc = FixedRate(rate, cwnd, quantum)
                            val p = Pacer()
                            var now = t0
                            var left = 0
                            for (round in 0 until 6) {
                                p.holdsData = round % 2 == 0
                                val burst = p.burst(cc, srtt, datagram, now)
                                assertTrue(burst >= datagram && burst <= maxOf(quantum, 65_536), "$what: burst $burst")
                                val next = p.nextSendTime(now, datagram, cc, srtt)
                                if (next != TimeMark.NEVER) {
                                    assertTrue(next > now, "$what: asked to come back at $next, now $now")
                                    now = next
                                    assertEquals(
                                        TimeMark.NEVER,
                                        p.nextSendTime(now, datagram, cc, srtt),
                                        "$what: at that time the datagram may leave",
                                    )
                                }
                                val past = p.onSent(now, datagram, srtt)
                                if (round == 4) p.onLost(past, now, now, srtt) else p.onAcknowledged(now, datagram, now, srtt, srtt)
                                left++
                            }
                            assertEquals(6, left)
                        }
                    }
                }
            }
        }
    }
}
