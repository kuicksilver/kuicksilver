// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.CollectingHandler
import io.kuicksilver.quic.TestFrame
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.wire.FrameDecoder
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.WireReader
import io.kuicksilver.quic.wire.WireWriter
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class AckTrackerTest {
    private val t0 = TimeMark(1_000_000_000L)

    private fun ackFrame(
        a: AckTracker,
        now: TimeMark,
        exponent: Int = 3,
    ): TestFrame.Ack {
        val b = PacketBuffer.allocate(512)
        try {
            val w = WireWriter(b, 0, b.capacity)
            a.writeAck(w, now, exponent)
            val h = CollectingHandler()
            FrameDecoder.decode(WireReader(b, 0, w.pos), PacketType.OneRtt, h)
            return h.frames.single() as TestFrame.Ack
        } finally {
            b.close()
        }
    }

    @Test fun ackAfterTwoAckElicitingPackets() {
        val a = AckTracker(64)
        a.onPacketReceived(0, true, t0)
        assertFalse(a.ackRequired)
        a.onPacketReceived(1, true, t0 + 1.milliseconds)
        assertTrue(a.ackRequired)
    }

    @Test fun ackDeadlineIs25ms() {
        val a = AckTracker(64)
        assertEquals(TimeMark.NEVER, a.ackDeadline(25.milliseconds))
        a.onPacketReceived(0, true, t0)
        assertEquals(t0 + 25.milliseconds, a.ackDeadline(25.milliseconds))
    }

    @Test fun initialAndHandshakeAckImmediately() {
        val a = AckTracker(64, immediate = true)
        a.onPacketReceived(0, true, t0)
        assertTrue(a.ackRequired)
    }

    @Test fun outOfOrderTriggersImmediateAck() {
        val a = AckTracker(64)
        a.onPacketReceived(0, true, t0)
        a.onPacketReceived(2, true, t0)
        assertTrue(a.ackRequired)
        val b = AckTracker(64)
        b.onPacketReceived(1, true, t0)
        assertFalse(b.ackRequired)
        b.onPacketReceived(0, true, t0)
        assertTrue(b.ackRequired, "a packet below the largest is reordering")
    }

    @Test fun nonAckElicitingAloneNeverTriggersAck() {
        val a = AckTracker(64)
        repeat(10) { a.onPacketReceived(it.toLong(), false, t0) }
        assertFalse(a.ackRequired)
        assertEquals(TimeMark.NEVER, a.ackDeadline(25.milliseconds))
    }

    @Test fun rangesCappedAt64OldestMerged() {
        val a = AckTracker(64)
        for (pn in 1..399 step 2) a.onPacketReceived(pn.toLong(), true, t0)
        val f = ackFrame(a, t0)
        assertTrue(f.ranges.size <= 64)
        assertEquals(399L, f.largest)
        assertEquals(399L to 399L, f.ranges.first())
        assertTrue(f.ranges.last().first > 1)
    }

    @Test fun ackDelayEncodedWithExponent3() {
        val a = AckTracker(64)
        a.onPacketReceived(7, true, t0)
        val f =
            ackFrame(
                a,
                t0 + 20.milliseconds,
            )
        ; assertEquals(2500L, f.ackDelay)
        assertEquals(listOf(7L to 7L), f.ranges)
    }

    @Test fun duplicateDetected() {
        val a = AckTracker(64)
        assertFalse(a.isDuplicate(5))
        a.onPacketReceived(5, true, t0)
        assertTrue(a.isDuplicate(5))
        assertFalse(a.isDuplicate(6))
    }

    @Test fun ackOfAckDropsOldRanges() {
        val a = AckTracker(64)
        for (pn in 0L..9L) a.onPacketReceived(pn, true, t0)
        val b = PacketBuffer.allocate(64)
        try {
            a.writeAck(WireWriter(b, 0, 64), t0, 3)
        } finally {
            b.close()
        }
        a.onPacketReceived(11, true, t0)
        a.onAckFrameAcknowledged(9)
        val f = ackFrame(a, t0)
        assertEquals(listOf(11L to 11L), f.ranges)
    }

    @Test fun reorderedPacketBelowTrackedRangesIsNotDuplicate() {
        // the first packets of a space arrive swapped: 1 then 0 — 0 was never seen, it is not a duplicate (final review, Important 12)
        val a = AckTracker(64)
        a.onPacketReceived(1, true, t0)
        assertFalse(a.isDuplicate(0))
        a.onPacketReceived(0, true, t0)
        assertEquals(1, a.rangeCount)
        // after the floor moved to L, L+2 then L+1: L+1 is new
        val b = AckTracker(64)
        for (pn in 0L..10L) b.onPacketReceived(pn, true, t0)
        b.onPacketReceived(13, true, t0)
        assertFalse(b.isDuplicate(12))
        assertFalse(b.isDuplicate(11))
        assertTrue(b.isDuplicate(13))
        assertTrue(b.isDuplicate(5))
    }

    @Test fun packetsBelowEvictedRangesAreDuplicates() {
        val a = AckTracker(4)
        for (pn in listOf(0L, 10L, 20L, 30L, 40L)) a.onPacketReceived(pn, true, t0) // five ranges: the lowest (0) was evicted
        assertEquals(4, a.rangeCount)
        assertTrue(a.isDuplicate(0), "at or below the evicted range: treated as seen")
        assertFalse(a.isDuplicate(5), "never received, above the watermark: not a duplicate")
        assertFalse(a.isDuplicate(15))
    }

    /** Once the peer acknowledged packets carrying our ACKs, the ranges below them are not reported again (RFC 9000 section 13.2.4); a lossy phase must not leave dozens of stale ranges in every later ACK. */
    @Test fun acknowledgedAckFramesRetireOldRanges() {
        val p = io.kuicksilver.quic.CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            var lossy = true
            p.filterToServer = { i, _ -> !(lossy && i % 5 == 3) } // every fifth client datagram is lost: the server sees many gaps
            val c = p.client
            val up = c.openStream(true)
            val chunk = ByteArray(8192)
            var sent = 0
            var got = 0

            fun pump(total: Int) =
                p.runUntil(30.seconds) {
                    val s = p.server!!
                    while (sent <
                        total
                    ) {
                        val n = c.writeStream(up, chunk, 0, minOf(chunk.size, total - sent), false)
                        if (n <= 0) break
                        sent += n
                    }
                    while (true) {
                        val n = s.readStream(up, chunk, 0, chunk.size)
                        if (n <=
                            0
                        ) {
                            break
                        }
                        got += n
                    }
                    got == total && c.stats.bytesInFlight == 0L
                }
            assertTrue(pump(300_000), "lossy upload finished")
            assertTrue(
                p.server!!.stats.ackRanges > 2,
                "the lossy phase left gaps: ${p.server!!.stats.ackRanges} lost ${c.stats.lostPackets} sent ${c.stats.packetsSent} recv ${p.server!!.stats.packetsReceived} dropped-index ${p.sentToServer}",
            )
            lossy = false
            assertTrue(pump(600_000), "clean upload finished")
            assertTrue(
                p.server!!.stats.ackRanges <= 2,
                "after the client acknowledged the server's ACKs only recent ranges remain: ${p.server!!.stats.ackRanges}",
            )
        }
    }

    @Test fun ceMarkedPacketIsAcknowledgedImmediately() {
        // RFC 9000 section 13.2.1: "an endpoint SHOULD immediately acknowledge all packets marked with the ECN Congestion Experienced
        // (CE) codepoint in the IP header", so the sender learns of the congestion within one RTT (quic-go queues an ACK the same way)
        val a = AckTracker(64)
        a.onPacketReceived(0, true, t0, ce = true)
        assertTrue(a.ackRequired)
        val b = AckTracker(64)
        b.onPacketReceived(0, false, t0, ce = true)
        assertFalse(b.ackRequired, "a packet that is not ack-eliciting still elicits no ACK")
    }

    @Test fun skippedPacketNumbersCostAtMostOneAckEach() {
        // quiche and quinn skip packet numbers on purpose (a defence against optimistic ACKs; 74 skips in 80 000 packets from
        // quiche's interop server, 11 in 77 000 from quinn's, measured 2026-10-20). A receiver cannot tell a skip from a loss, so
        // the packet after it is acknowledged at once (RFC 9000 section 13.2.1; quic-go, quinn and ngtcp2 do the same), but only
        // that packet: the ones after it are acknowledged every second packet again, and the hole stays a gap in the ranges
        for (offset in 0 until 50) {
            val a = AckTracker(64)
            var pn = 0L
            var acks = 0
            var skips = 0
            var last: TestFrame.Ack? = null
            repeat(1000) { i ->
                if (i > 0 && i % 50 == offset) {
                    pn++
                    skips++
                }
                a.onPacketReceived(pn++, true, t0)
                if (a.ackRequired) {
                    acks++
                    last = ackFrame(a, t0)
                }
            }
            assertTrue(acks in 500..500 + skips, "offset $offset: $acks ACKs for 1000 packets with $skips skipped numbers")
            assertEquals(skips + 1, last!!.ranges.size, "offset $offset: every skipped number is a gap: ${last.ranges}")
        }
    }

    @Test fun refusedPacketIsSeenButNeverAcknowledged() {
        // RFC 9000 sections 12.3 and 13.1: a packet dropped after some of its frames ran is not processed again, nor acknowledged
        val a = AckTracker(64)
        a.onPacketReceived(0, true, t0)
        a.onPacketRefused(1)
        a.onPacketReceived(2, true, t0)
        assertTrue(a.isDuplicate(1))
        assertFalse(a.isDuplicate(3))
        val ack = ackFrame(a, t0)
        assertEquals(2L, ack.largest)
        assertEquals(listOf(2L to 2L, 0L to 0L), ack.ranges, "packet 1 stays a gap in the ACK")
    }

    @Test fun refusedPacketsBeyondTheKeptOnesBecomeAFloor() {
        val a = AckTracker(64)
        for (pn in 0L until 20) a.onPacketRefused(2 * pn)
        for (pn in 0L until 20) assertTrue(a.isDuplicate(2 * pn), "refused $pn")
        assertTrue(a.isDuplicate(5), "below the floor of the forgotten refusals")
        assertFalse(a.isDuplicate(41))
    }

    @Test fun refusedPacketsAlreadySeenSpendNoSlot() {
        // a refused number at or below a floor, or already kept, is a duplicate already: it must not push kept ones out
        val a = AckTracker(64)
        for (pn in 0L until 20) a.onPacketRefused(2 * pn) // keeps 8..38, floor at 6
        repeat(16) { a.onPacketRefused(3) }
        repeat(16) { a.onPacketRefused(38) }
        assertFalse(a.isDuplicate(39), "kept refusals were evicted by numbers already seen")
        assertFalse(a.isDuplicate(9))
        assertTrue(a.isDuplicate(8))
    }

    /** A PATH_CHALLENGE's acknowledge-at-once mark ends with its packet: a refused one (never acknowledged) leaves nothing behind. */
    @Test fun acknowledgeAtOnceDoesNotOutliveARefusedPacket() {
        val a = AckTracker(64)
        a.onPacketReceived(1, ackEliciting = false, arrivedAt = t0)
        a.acknowledgeAtOnce()
        a.onPacketRefused(9) // the packet that carried the challenge ran into a full reassembly buffer
        a.onPacketReceived(2, ackEliciting = true, arrivedAt = t0)
        assertFalse(a.ackRequired, "the next ack-eliciting packet waits for max_ack_delay as usual")
        a.acknowledgeAtOnce()
        a.onPacketReceived(3, ackEliciting = false, arrivedAt = t0)
        a.acknowledgeAtOnce()
        a.onPacketReceived(4, ackEliciting = true, arrivedAt = t0)
        assertTrue(a.ackRequired)
    }

    /**
     * A reordered packet that extends a lower range must not merge it with the range above: packets 8 and 9 were never received and
     * must not be acknowledged (RFC 9000 section 13.1: only packets "that have been received and processed").
     */
    @Test fun negative_extendingALowerRangeDoesNotSwallowTheGapAbove() {
        val a = AckTracker(64)
        for (pn in listOf(10L, 11L, 12L, 5L, 6L, 7L)) a.onPacketReceived(pn, true, t0)
        assertEquals(listOf(10L to 12L, 5L to 7L), ackFrame(a, t0).ranges)
        assertFalse(a.isDuplicate(8))
        assertFalse(a.isDuplicate(9))
    }

    /** A gap filled between two ranges merges them, and a packet below every range after that becomes its own range. */
    @Test fun packetBelowAllRangesAfterAMergeIsKept() {
        val a = AckTracker(64)
        for (pn in listOf(10L, 12L, 11L, 5L)) a.onPacketReceived(pn, true, t0)
        assertEquals(listOf(10L to 12L, 5L to 5L), ackFrame(a, t0).ranges)
        assertTrue(a.isDuplicate(5))
    }

    /**
     * RFC 9000 section 13.2.1: an endpoint "SHOULD generate and send an ACK frame without delay when it receives an ack-eliciting
     * packet ... when the packet has a packet number larger than the highest-numbered ack-eliciting packet that has been received
     * and there are missing packets between that packet and this packet", also when the highest so far is packet 0.
     */
    @Test fun gapAfterPacketZeroIsAcknowledgedAtOnce() {
        val a = AckTracker(64)
        a.onPacketReceived(0, true, t0)
        ackFrame(a, t0) // packet 0 acknowledged: nothing pending
        assertFalse(a.ackRequired)
        a.onPacketReceived(2, true, t0)
        assertTrue(a.ackRequired, "packet 1 is missing")
    }

    /**
     * RFC 9000 section 12.3: "A receiver MUST discard a newly unprotected packet unless it is certain that it has not processed
     * another packet with the same packet number". The largest packet of an ACK frame the peer acknowledged stays a duplicate after
     * its range is no longer reported.
     */
    @Test fun negative_packetAtTheAcknowledgedAckFloorIsADuplicate() {
        val a = AckTracker(64)
        for (pn in 0L..5L) a.onPacketReceived(pn, true, t0)
        a.onAckFrameAcknowledged(5)
        assertTrue(a.isDuplicate(5))
        assertTrue(a.isDuplicate(4))
        assertFalse(a.isDuplicate(6))
    }

    /** RFC 9000 section 19.3.2: "ECT1 Count: A variable-length integer representing the total number of packets received with the ECT(1) codepoint". */
    @Test fun ect1PacketsAreCounted() {
        val a = AckTracker(64)
        a.onEcn(io.kuicksilver.quic.Ecn.Ect1)
        a.onEcn(io.kuicksilver.quic.Ecn.Ect0)
        a.onEcn(io.kuicksilver.quic.Ecn.Ect1)
        a.onPacketReceived(0, true, t0)
        assertEquals(listOf(1L, 2L, 0L), ackFrame(a, t0).ecn)
    }

    /** The size the builder reserves for the ACK frame ([AckTracker.ackOverhead]) is the size [AckTracker.writeAck] writes. */
    @Test fun ackOverheadMatchesTheWrittenFrame() {
        val a = AckTracker(64)
        assertEquals(0, a.ackOverhead(t0, 3))
        for (pn in listOf(0L, 1L, 5L, 9L, 300L)) a.onPacketReceived(pn, true, t0)
        val b = PacketBuffer.allocate(512)
        try {
            val w = WireWriter(b, 0, b.capacity)
            val expected = a.ackOverhead(t0 + 1.milliseconds, 3)
            a.writeAck(w, t0 + 1.milliseconds, 3)
            assertEquals(w.pos, expected)
        } finally {
            b.close()
        }
    }

    /**
     * RFC 9000 section 13.2.3: "An ACK frame is expected to fit within a single QUIC packet. If it does not, then older
     * ranges (those with the smallest packet numbers) are omitted." A frame with more ranges than the packet has room for
     * carries those that fit; it used to be left out whole, and an ACK that never fits was never sent.
     */
    @Test fun anAckLargerThanTheRoomCarriesTheMostRecentRangesThatFit() {
        val a = AckTracker(64)
        for (i in 0 until 40) a.onPacketReceived(i * 100L, true, t0)
        val whole = a.ackOverhead(t0, 3)
        assertEquals(40, a.rangesThatFit(t0, 3, whole), "the whole frame fits its own size")
        assertEquals(39, a.rangesThatFit(t0, 3, whole - 1), "one byte less: one range less")
        val room = 60
        val fit = a.rangesThatFit(t0, 3, room)
        assertTrue(fit in 1 until 40, "$fit of 40 ranges fit $room bytes")
        val b = PacketBuffer.allocate(512)
        try {
            val w = WireWriter(b, 0, room)
            a.writeAck(w, t0, 3, fit)
            assertTrue(w.pos <= room, "the frame stays within the room: ${w.pos}")
            val h = CollectingHandler()
            FrameDecoder.decode(WireReader(b, 0, w.pos), PacketType.OneRtt, h)
            val f = h.frames.single() as TestFrame.Ack
            assertEquals(3900L, f.largest, "the largest packet is always reported")
            assertEquals(fit, f.ranges.size, "the most recent ranges")
            // one more range would not have fitted
            val w2 = WireWriter(b, 0, b.capacity)
            a.writeAck(w2, t0, 3, fit + 1)
            assertTrue(w2.pos > room)
        } finally {
            b.close()
        }
        assertEquals(TimeMark.NEVER, a.ackDeadline(25.milliseconds), "the frame with the largest ranges settles what was owed")
        assertEquals(40, a.rangeCount, "ranges left out stay tracked for a later frame")
    }

    /** No room for even the most recent range: nothing can be written. */
    @Test fun negative_noRangeFitsARoomBelowTheSmallestFrame() {
        val a = AckTracker(64)
        assertEquals(0, a.rangesThatFit(t0, 3, 100), "nothing received: nothing to write")
        a.onPacketReceived(70_000L, true, t0)
        val smallest = a.ackOverhead(t0, 3)
        assertEquals(1, a.rangesThatFit(t0, 3, smallest))
        assertEquals(0, a.rangesThatFit(t0, 3, smallest - 1))
        assertEquals(0, a.rangesThatFit(t0, 3, 0))
        assertEquals(0, a.rangesThatFit(t0, 3, -5), "a negative room is no room")
    }

    /** ECN counts are part of every frame, cut or not (RFC 9000 section 13.4.1). */
    @Test fun aCutAckKeepsItsEcnCounts() {
        val a = AckTracker(64)
        a.onEcn(io.kuicksilver.quic.Ecn.Ect0)
        for (i in 0 until 10) a.onPacketReceived(i * 100L, true, t0)
        val fit = a.rangesThatFit(t0, 3, 20)
        assertTrue(fit in 1 until 10)
        val b = PacketBuffer.allocate(64)
        try {
            val w = WireWriter(b, 0, 20)
            a.writeAck(w, t0, 3, fit)
            val h = CollectingHandler()
            FrameDecoder.decode(WireReader(b, 0, w.pos), PacketType.OneRtt, h)
            assertEquals(listOf(1L, 0L, 0L), (h.frames.single() as TestFrame.Ack).ecn)
        } finally {
            b.close()
        }
    }

    /**
     * An ACK a poll could not send ([AckTracker.unserved]) is no timer's work until a new ack-eliciting packet arrives or
     * the frame is written: its deadline, which only a poll serves, would otherwise stay in the past.
     */
    @Test fun anUnservedAckHasNoTimerDeadlineUntilSomethingChanges() {
        val a = AckTracker(64)
        a.onPacketReceived(1, true, t0)
        a.onPacketReceived(2, true, t0)
        assertEquals(t0, a.timerDeadline(25.milliseconds), "owed at once")
        a.unserved = true
        assertEquals(TimeMark.NEVER, a.timerDeadline(25.milliseconds))
        assertEquals(t0, a.ackDeadline(25.milliseconds), "still owed: every poll tries")
        a.onPacketReceived(3, false, t0)
        assertEquals(TimeMark.NEVER, a.timerDeadline(25.milliseconds), "a packet that elicits no ACK changes nothing")
        a.onPacketReceived(4, true, t0 + 5.milliseconds)
        assertEquals(t0, a.timerDeadline(25.milliseconds), "a new packet to acknowledge: the timer asks the poll again")
        a.unserved = true
        ackFrame(a, t0 + 6.milliseconds)
        assertFalse(a.unserved, "written: nothing is unserved")
        assertEquals(TimeMark.NEVER, a.timerDeadline(25.milliseconds))
    }

    /** RFC 9000 section 13.2.5: the ACK Delay counts from the arrival of the largest packet, a wait for its keys included. */
    @Test fun theAckDelayCountsFromTheArrivalOfTheLargestPacket() {
        val a = AckTracker(64)
        a.onPacketReceived(3, true, t0) // held; fed at t0 + 300 ms
        assertEquals(300_000L, ackFrame(a, t0 + 300.milliseconds, exponent = 0).ackDelay)
        // a packet processed as it came in behind it: the delay is that packet's
        a.onPacketReceived(4, true, t0 + 300.milliseconds)
        assertEquals(2_000L, ackFrame(a, t0 + 302.milliseconds, exponent = 0).ackDelay)
        // a held packet below the largest changes nothing
        a.onPacketReceived(2, true, t0)
        assertEquals(5_000L, ackFrame(a, t0 + 305.milliseconds, exponent = 0).ackDelay)
    }
}
