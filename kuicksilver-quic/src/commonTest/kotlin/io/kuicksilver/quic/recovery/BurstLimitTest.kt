// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import io.kuicksilver.quic.TimeMark
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes

/** What a path has shown to take at once (RFC 9002 section 7.7: "A sender with knowledge that the network path to the receiver can absorb larger bursts MAY use a higher limit"). */
class BurstLimitTest {
    private val rtt = 20.milliseconds

    /** A path of 100 MB/s whose bursts leave a round trip apart: 12 000 bytes without knowledge, datagrams of 1200. */
    private inner class Sender {
        val limit = BurstLimit()
        var now = TimeMark(7_000_000_000L)
        var latest = rtt

        /** Which datagrams of the last burst were past the initial window. */
        var past = listOf<Boolean>()
        var sentAt = now

        fun allowed(): Long = limit.bytes(now, rtt, 12_000, 100_000_000, 1200)

        fun send(
            datagrams: Int,
            idle: Boolean = false,
        ) {
            allowed()
            sentAt = now
            past = List(datagrams) { limit.onSent(now, 1200, rtt, idle) }
        }

        fun acknowledge(
            datagrams: Int,
            at: TimeMark = sentAt,
        ) = repeat(datagrams) { limit.onAcknowledged(at, 1200, now, latest, rtt) }

        fun lose(
            vararg index: Int,
            at: TimeMark = sentAt,
        ) = index.forEach { limit.onLost(past[it], at, now, rtt) }

        /** A burst of all that is allowed, acknowledged whole after a round trip, [times] times. */
        fun rounds(times: Int) =
            repeat(times) {
                val n = (allowed() / 1200).toInt()
                send(n)
                now += rtt
                acknowledge(n)
            }

        /** A burst of all that is allowed whose last datagram is lost. */
        fun roundWithALoss() {
            val n = (allowed() / 1200).toInt()
            send(n)
            now += rtt
            acknowledge(n - 1)
            lose(n - 1)
        }
    }

    @Test fun theLimitGrowsByAQuarterPerBurstAcknowledgedWholeUpTo64KiB() {
        val s = Sender()
        val seen =
            List(10) {
                s.allowed().also { s.rounds(1) }
            }
        assertEquals(listOf(12_000L, 15_000, 18_750, 23_437, 29_296, 36_620, 45_775, 57_218, 65_536, 65_536), seen)
    }

    @Test fun aBurstThatDidNotUseTheLimitOrIsNotAcknowledgedWholeDoesNotRaiseIt() {
        val s = Sender()
        s.send(8)
        s.now += rtt
        s.acknowledge(8)
        assertEquals(12_000L, s.allowed(), "9 600 of 12 000 bytes prove nothing")
        s.send(10)
        s.now += rtt
        s.acknowledge(9)
        assertEquals(12_000L, s.allowed(), "a datagram is still out")
        s.acknowledge(1)
        assertEquals(15_000L, s.allowed())
        // the acknowledgments of other bursts are not this one's
        s.send(12)
        val first = s.sentAt
        s.now += 5.milliseconds
        s.send(12)
        s.now += rtt
        s.acknowledge(12)
        assertEquals(15_000L, s.allowed(), "the burst followed is the first")
        s.acknowledge(12, at = first)
        assertEquals(18_750L, s.allowed())
    }

    @Test fun onlyWhatFollowsTheInitialWindowOfABurstIsPastIt() {
        val s = Sender()
        s.rounds(3)
        s.send(19)
        assertEquals(List(10) { false } + List(9) { true }, s.past)
        s.now += 5.milliseconds
        s.send(3)
        assertEquals(List(3) { false }, s.past, "a new burst: the rate has long covered the last one")
    }

    /** Two polls some microseconds apart, as a batch of 32 datagrams splits a burst: one burst for the path. */
    @Test fun aBurstSentInTwoPollsIsOne() {
        val s = Sender()
        s.rounds(8)
        assertEquals(65_536L, s.allowed())
        s.send(32)
        val first = s.sentAt
        s.now += 20.microseconds
        s.send(20)
        assertTrue(s.past.all { it }, "past the initial window from its first datagram on")
        s.now += rtt
        s.lose(0)
        assertEquals(12_000L, s.allowed(), "lost past the initial window")
        assertTrue(first < s.sentAt)
    }

    /** RFC 9002 section 7.7: "Senders SHOULD limit bursts to the initial congestion window" but for that knowledge: a loss ends it. */
    @Test fun aLossPastTheInitialWindowFallsBackAndTheSizeThatFailedWaits() {
        val s = Sender()
        s.rounds(3)
        assertEquals(23_437L, s.allowed())
        s.roundWithALoss()
        assertEquals(12_000L, s.allowed())
        s.rounds(10)
        assertEquals(18_750L, s.allowed(), "it grows again, to below what failed")
        s.rounds(BurstLimit.FIRST_WAIT - 12)
        assertEquals(18_750L, s.allowed(), "for ${BurstLimit.FIRST_WAIT} round trips")
        s.rounds(4)
        assertTrue(s.allowed() > 23_437L, "then it is tried again: ${s.allowed()}")
    }

    @Test fun eachFailureWaitsLongerUpToABound() {
        val s = Sender()

        /** Round trips from a failure until a burst of the size that failed (or a larger one) leaves again. */
        fun roundsUntilTriedAgain(): Int {
            while (s.allowed() <= 12_000L) s.rounds(1)
            s.roundWithALoss() // at 15 000: every size above the initial window fails
            var n = 0
            while (s.allowed() <= 12_000L) {
                s.rounds(1)
                n++
            }
            return n
        }
        val waits = List(4) { roundsUntilTriedAgain() }
        assertTrue(waits[0] in 256..258 && waits.drop(1).all { it in 1024..1026 }, "$waits")
        // what holds for longer than the longest wait was not the burst's fault: the next failure starts over
        s.rounds(1_100)
        s.roundWithALoss()
        val failed = 65_536L
        s.rounds(200)
        assertTrue(s.allowed() < failed)
        s.rounds(60)
        assertEquals(failed, s.allowed())
    }

    @Test fun aLossDuringTheWaitStartsItAgain() {
        val s = Sender()
        s.rounds(1)
        s.roundWithALoss()
        s.rounds(200)
        s.send(10)
        s.now += rtt
        s.lose(3)
        s.rounds(200)
        assertEquals(12_000L, s.allowed(), "round trips without a loss are counted")
        s.rounds(60)
        assertTrue(s.allowed() > 12_000L)
    }

    /** CUBIC fills a buffer regularly, and any packet may be hit then: within the initial window it says nothing about larger bursts. */
    @Test fun aLossWithinTheInitialWindowOfItsBurstSaysNothing() {
        val s = Sender()
        s.rounds(3)
        s.send(19)
        s.now += rtt
        s.lose(2, 9)
        assertEquals(23_437L, s.allowed())
        s.rounds(1)
        assertEquals(29_296L, s.allowed())
    }

    /**
     * A queue that already held more than the burst (100 MB/s x 1 ms = 100 000 bytes) dropped the packet because it was full, whatever
     * the burst's size. ACKs that come in batches raise the RTT of most packets and not of all: they are no such queue.
     */
    @Test fun aLossBehindAFullQueueSaysNothing() {
        val s = Sender()
        s.rounds(9)
        s.latest = rtt + 1.milliseconds
        s.now += rtt
        s.rounds(3)
        s.roundWithALoss()
        assertEquals(65_536L, s.allowed(), "the window filled the queue")

        val batched = Sender()
        batched.rounds(9)
        repeat(4) {
            batched.latest = rtt + 4.milliseconds
            batched.send(54)
            batched.now += rtt
            batched.acknowledge(50)
            batched.latest = rtt // the last of the batch
            batched.acknowledge(4)
            batched.now += 1.milliseconds
        }
        batched.roundWithALoss()
        assertEquals(12_000L, batched.allowed(), "the queue was empty")
    }

    /** The queue is measured against the smallest RTT since the last loss: a longer route is not a queue for good. */
    @Test fun aLongerRouteCountsAsAQueueOnce() {
        val s = Sender()
        s.rounds(9)
        s.latest = rtt + 5.milliseconds
        s.now += rtt
        s.rounds(3)
        s.roundWithALoss()
        assertEquals(65_536L, s.allowed(), "taken for a queue")
        s.now += rtt
        s.rounds(3)
        s.roundWithALoss()
        assertEquals(12_000L, s.allowed(), "the second time it is the path's RTT")
    }

    @Test fun aFallWhoseLossesWereAllSpuriousIsTakenBack() {
        val s = Sender()
        s.rounds(3)
        s.send(19)
        s.now += rtt
        s.acknowledge(16)
        s.lose(3, 17, 18)
        val declared = s.now
        assertEquals(12_000L, s.allowed())
        s.now += 2.milliseconds
        s.limit.onSpuriousLoss(declared, s.now)
        s.limit.onSpuriousLoss(declared, s.now)
        assertEquals(12_000L, s.allowed(), "one of the three is still lost")
        s.limit.onSpuriousLoss(declared, s.now)
        assertEquals(23_437L, s.allowed())
        s.rounds(1)
        assertEquals(29_296L, s.allowed(), "and nothing waits")
        s.limit.onSpuriousLoss(declared, s.now)
        assertEquals(29_296L, s.allowed(), "there is no other fall to take back")
    }

    /** RFC 9002 section 7.7: the late acknowledgment of a packet sent before persistent congestion or idle is no knowledge of the path after it. */
    @Test fun aSpuriousLossFromBeforeAResetBringsNothingBack() {
        val s = Sender()
        s.rounds(9)
        s.roundWithALoss()
        val declared = s.now
        s.limit.reset()
        s.now += 2.milliseconds
        s.limit.onSpuriousLoss(declared, s.now)
        assertEquals(12_000L, s.allowed())
        s.rounds(9)
        assertEquals(65_536L, s.allowed(), "the size did not fail, so nothing waits")
    }

    /** What was learnt since the reset stays, and stays as old as it is. */
    @Test fun aSpuriousLossFromBeforeAResetDoesNotRenewWhatWasLearntSince() {
        val s = Sender()
        s.rounds(3)
        s.roundWithALoss()
        val declared = s.now
        s.limit.reset()
        s.rounds(1)
        assertEquals(15_000L, s.allowed())
        s.now += rtt * (BurstLimit.FRESH - 1)
        s.limit.onSpuriousLoss(declared, s.now)
        assertEquals(15_000L, s.allowed())
        s.now += rtt * 2
        assertEquals(12_000L, s.allowed())
    }

    /** The packets of one flight are declared lost over several ACKs, or in bursts that left before the first verdict: one failure. */
    @Test fun theLossesOfOneFlightAreOneFailure() {
        val s = Sender()
        s.rounds(3)
        s.send(19)
        val first = s.sentAt
        s.now += 5.milliseconds
        s.send(19)
        s.now += rtt
        s.lose(17, at = first)
        s.now += 1.milliseconds
        s.lose(18, at = first)
        s.lose(17, 18)
        s.rounds(BurstLimit.FIRST_WAIT + 8)
        assertTrue(s.allowed() > 23_437L, "the first wait, not the second: ${s.allowed()}")
    }

    /** The first larger burst after minutes: what the path took then is forgotten, and learnt again from the initial window. */
    @Test fun knowledgeNotUsedForLongIsForgotten() {
        val s = Sender()
        s.rounds(9)
        repeat(3_000) {
            s.send(1)
            s.now += rtt
            s.acknowledge(1)
        }
        assertEquals(12_000L, s.allowed(), "a minute of single datagrams")
        s.rounds(1)
        assertEquals(15_000L, s.allowed())
        s.now += 5.minutes
        s.send(10, idle = true)
        assertEquals(12_000L, s.allowed(), "after idle")
    }

    /** Bursts a little above the initial window say nothing about 64 KiB, however many there are; those of half the limit do. */
    @Test fun smallerBurstsDoNotKeepTheLimit() {
        val s = Sender()
        s.rounds(9)

        fun bursts(datagrams: Int) =
            repeat(BurstLimit.FRESH + 2) {
                s.send(datagrams)
                s.now += rtt
                s.acknowledge(datagrams)
            }
        bursts(28)
        assertEquals(65_536L, s.allowed(), "33 600 bytes at a time")
        bursts(11)
        assertTrue(s.allowed() <= 18_750L, "13 200 bytes at a time: ${s.allowed()}")
    }

    /** A round trip without a packet while nothing waited for the pacer is idle time; a wait for the pacer or a shorter pause is not. */
    @Test fun aRoundTripOfIdleTimeForgetsWhatThePathTook() {
        for ((pause, idle, left) in listOf(
            Triple(rtt * 2, true, 12_000L),
            Triple(rtt * 2, false, 65_536L),
            Triple(rtt / 2, true, 65_536L),
        )) {
            val s = Sender()
            s.rounds(8)
            s.now += pause - rtt // the last round left a round trip ago
            s.send(1, idle)
            assertEquals(left, s.allowed(), "$pause, idle $idle")
        }
    }

    @Test fun aResetForgetsWhatThePathTookAndNotWhatFailed() {
        val s = Sender()
        s.rounds(3)
        s.roundWithALoss()
        s.rounds(5)
        assertEquals(18_750L, s.allowed())
        s.limit.reset()
        assertEquals(12_000L, s.allowed())
        s.rounds(5)
        assertEquals(18_750L, s.allowed(), "the size that failed still waits")
    }

    /** Packets whose keys were dropped are neither acknowledged nor lost: the next bursts are followed all the same. */
    @Test fun aBurstNeverResolvedDoesNotEndTheLearning() {
        val s = Sender()
        s.send(10)
        repeat(12) {
            s.now += rtt
            s.send(10)
            s.now += rtt
            s.acknowledge(10)
        }
        assertTrue(s.allowed() > 12_000L)
    }

    /**
     * Any order of sends, acknowledgments, losses and spurious losses, at any times, rates and RTTs: between the initial window and 64 KiB, and
     * back at the initial window after a loss past it that no queue explains.
     */
    @Test fun negative_anyHistoryStaysWithinTheBounds() {
        for (seed in 1..50) {
            val random = kotlin.random.Random(seed)
            val limit = BurstLimit()
            var now = TimeMark(random.nextLong(1, 1_000_000_000_000))
            val rtts = listOf(Duration.ZERO, 1.microseconds, 20.milliseconds, 100_000.minutes)
            var rate = 1L
            var srtt = rtt
            val flight = ArrayDeque<Pair<TimeMark, Boolean>>()
            var declared = now
            repeat(3_000) {
                if (random.nextInt(20) == 0) rate = 1L shl random.nextInt(63)
                if (random.nextInt(50) == 0) srtt = rtts[random.nextInt(rtts.size)]
                now += random.nextLong(3_000_000).microseconds / (1 + random.nextInt(1_000_000))
                val allowed = limit.bytes(now, srtt, 12_000, rate, 1200)
                assertTrue(allowed in 12_000..65_536, "seed $seed: $allowed")
                when (random.nextInt(8)) {
                    0, 1, 2 -> {
                        repeat((allowed / 1200).toInt()) { flight += now to limit.onSent(now, 1200, srtt, random.nextInt(30) == 0) }
                    }

                    3, 4, 5 -> {
                        while (flight.isNotEmpty() && random.nextInt(60) != 0) {
                            limit.onAcknowledged(flight.removeFirst().first, 1200, now, srtt, srtt)
                        }
                    }

                    6 -> {
                        flight.removeFirstOrNull()?.let { (at, past) ->
                            limit.onLost(past, at, now, srtt)
                            declared = now
                        }
                    }

                    else -> {
                        if (random.nextInt(4) == 0) {
                            limit.onSpuriousLoss(declared, now)
                        } else if (random.nextInt(9) == 0) {
                            limit.reset()
                        }
                    }
                }
                if (flight.size > 2_000) flight.clear()
            }
        }
    }

    @Test fun nothingIsPastTheInitialWindowOfASinglePacket() {
        val s = Sender()
        s.send(1)
        assertFalse(s.past.single())
    }
}
