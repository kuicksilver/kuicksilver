// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.endpoint.EndpointPair
import io.kuicksilver.quic.recovery.CongestionEvent
import io.kuicksilver.quic.recovery.CongestionKind
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * RFC 9002 section 7.8: the window grows only on ACKs of a sender that used it. The core judges that per ACK frame from what was in
 * flight before the frame (as quic-go's isCwndLimited(priorInFlight)), not from what is left after the frame's earlier packets.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class AppLimitedTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val t0 = TimeMark(50_000_000_000L)

    private fun withListener(block: (ConnectionLossListener) -> Unit) = withCore { _, l -> block(l) }

    private fun withCore(block: (ConnectionCore, ConnectionLossListener) -> Unit) {
        val p = EndpointPair()
        p.use { _ ->
            val c: ConnectionCore = p.connect()
            assertTrue(p.confirmed(c))
            block(c, ConnectionLossListener(c))
        }
    }

    /** One ACK frame acknowledging [packets] packets of 1200 bytes sent at [sent], as loss detection reports it. */
    private fun ackFrame(
        l: ConnectionLossListener,
        cc: io.kuicksilver.quic.CongestionController,
        packets: Int,
        sent: TimeMark,
        now: TimeMark,
    ) {
        l.onAckFrameStart()
        val e = CongestionEvent()
        repeat(packets) {
            e.kind = CongestionKind.Acked
            e.bytes = 1200
            e.sentTime = sent
            e.now = now
            e.pathId = 0
            e.cc = cc
            l.onCongestion(e)
        }
        l.onAckProcessed(now)
    }

    @Test fun aFullWindowAcknowledgedInOneFrameGrowsByAllOfIt() {
        // slow start: ten packets fill the 12 000-byte window; one ACK frame for all ten must count all ten (the old test, bytes in
        // flight below cwnd / 2 after each packet, called the second half of the frame application-limited)
        withListener { l ->
            val cc = NewReno(1200)
            repeat(10) { cc.onPacketSent(t0, 1200) }
            ackFrame(l, cc, 10, t0, t0 + 50.milliseconds)
            assertEquals(24_000L, cc.cwnd)
        }
    }

    /** An application's controller whose `hashCode` follows its state (a data class with its window in it). */
    private class StateHashed(
        val inner: NewReno,
    ) : io.kuicksilver.quic.CongestionController by inner {
        override fun hashCode(): Int = (inner.cwnd * 31 + inner.bytesInFlight).toInt()

        override fun equals(other: Any?): Boolean = other is StateHashed && other.inner === inner
    }

    @Test fun aControllerWhoseHashFollowsItsStateKeepsItsStateBeforeTheFrame() {
        // the state before the frame is looked up by the controller's identity: by its hashCode, each acknowledged packet (which
        // changes the window and the bytes in flight) found no entry and took the state after the packets before it as "before"
        withListener { l ->
            val cc = StateHashed(NewReno(1200))
            repeat(10) { cc.onPacketSent(t0, 1200) }
            ackFrame(l, cc, 10, t0, t0 + 50.milliseconds)
            assertEquals(24_000L, cc.cwnd)
        }
    }

    /**
     * One ACK frame acknowledging the packets of six controllers in turns (a b c d e f a b ...): each is judged by its own state
     * before the frame, also once the fifth makes the listener switch from a scan to a table (the scanned ones keep their
     * indices). a and b had their windows full and grow by all of them; c to f used half and stay (RFC 9002 section 7.8).
     */
    @Test fun controllersTakingTurnsInOneFrameAreEachJudgedByTheirOwnStateBefore() {
        withListener { l ->
            val ccs = List(6) { NewReno(1200) }
            val packets = intArrayOf(10, 10, 5, 5, 5, 5)
            for (i in ccs.indices) repeat(packets[i]) { ccs[i].onPacketSent(t0, 1200) }
            l.onAckFrameStart()
            val e = CongestionEvent()
            for (round in 0 until 10) {
                for (i in ccs.indices) {
                    if (round >= packets[i]) continue
                    e.kind = CongestionKind.Acked
                    e.bytes = 1200
                    e.sentTime = t0
                    e.now = t0 + 50.milliseconds
                    e.pathId = 0
                    e.cc = ccs[i]
                    l.onCongestion(e)
                }
            }
            l.onAckProcessed(t0 + 50.milliseconds)
            assertEquals(listOf(24_000L, 24_000L, 12_000L, 12_000L, 12_000L, 12_000L), ccs.map { it.cwnd })
        }
    }

    /** An application's controller whose bytes in flight throw once when [armed]. */
    private class ThrowsOnce(
        val inner: NewReno,
    ) : io.kuicksilver.quic.CongestionController by inner {
        var armed = false
        override val bytesInFlight: Long
            get() {
                if (armed) {
                    armed = false
                    throw IllegalStateException("planted: bytes in flight")
                }
                return inner.bytesInFlight
            }
    }

    /**
     * Two controllers of a frame throw when their state is read, the fifth (the one that switches the listener to a table)
     * and the seventh (one the table takes): nothing changed before the read, so the rest of the frame still judges each
     * controller by its own state before it, the throwers too at their next event (half their windows used: they stay). A
     * controller put in the table or counted before its read would leave the table's ids and the slots apart. The table is
     * the one an earlier frame of a crowd left (kept, emptied).
     */
    @Test fun controllersThrowingWhenReadLeaveEachControllerItsStateBefore() {
        withListener { l ->
            val crowd = List(20) { NewReno(1200).also { it.onPacketSent(t0, 1200) } }
            l.onAckFrameStart()
            for (cc in crowd) {
                val e = CongestionEvent()
                e.kind = CongestionKind.Acked
                e.bytes = 1200
                e.sentTime = t0
                e.now = t0 + 40.milliseconds
                e.pathId = 0
                e.cc = cc
                l.onCongestion(e)
            }
            l.onAckProcessed(t0 + 40.milliseconds)
            assertTrue(l.priorTableForTest, "the crowd's table stays for the next frame")
            val fifth = ThrowsOnce(NewReno(1200))
            val seventh = ThrowsOnce(NewReno(1200))
            val ccs = listOf(NewReno(1200), NewReno(1200), NewReno(1200), NewReno(1200), fifth, NewReno(1200), seventh, NewReno(1200))
            val packets = intArrayOf(10, 10, 5, 5, 5, 5, 5, 10)
            for (i in ccs.indices) repeat(packets[i]) { ccs[i].onPacketSent(t0, 1200) }
            fifth.armed = true
            seventh.armed = true
            l.onAckFrameStart()
            val e = CongestionEvent()
            var thrown = 0
            for (round in 0 until 10) {
                for (i in ccs.indices) {
                    if (round >= packets[i]) continue
                    e.kind = CongestionKind.Acked
                    e.bytes = 1200
                    e.sentTime = t0
                    e.now = t0 + 50.milliseconds
                    e.pathId = 0
                    e.cc = ccs[i]
                    try {
                        l.onCongestion(e)
                    } catch (_: IllegalStateException) {
                        thrown++
                    }
                }
            }
            l.onAckProcessed(t0 + 50.milliseconds)
            assertEquals(2, thrown)
            assertEquals(listOf(24_000L, 24_000L, 12_000L, 12_000L, 12_000L, 12_000L, 12_000L, 24_000L), ccs.map { it.cwnd })
        }
    }

    /**
     * Finding the controllers of one frame is linear in its events however many controllers there are: a scan of at most four,
     * then a table, whose probes are counted (a crowd found by the scan alone probes nothing and fails too).
     */
    @Test fun negative_theControllersOfOneFrameAreFoundInLinearWork() {
        withListener { l ->
            fun work(n: Int): Long {
                val ccs = List(n) { NewReno(1200).also { cc -> cc.onPacketSent(t0, 1200) } }
                val before = l.priorTableProbesForTest
                l.onAckFrameStart()
                val e = CongestionEvent()
                repeat(2) {
                    for (cc in ccs) {
                        e.kind = CongestionKind.Acked
                        e.bytes = 600
                        e.sentTime = t0
                        e.now = t0 + 50.milliseconds
                        e.pathId = 0
                        e.cc = cc
                        l.onCongestion(e)
                    }
                }
                l.onAckProcessed(t0 + 50.milliseconds)
                return l.priorTableProbesForTest - before
            }
            val small = work(1_000)
            val large = work(4_000)
            assertTrue(large >= 4_000, "the table finds the controllers of the crowd: $large probes for 8 000 events")
            assertTrue(large <= 4L * 2 * 4_000, "at most 4 probes per event on average: $large for 8 000")
            assertTrue(large <= 6 * small, "4 times the events, at most 6 times the probes: $small, then $large")
            assertEquals(0, io.kuicksilver.quic.recovery.NO_GROUPS.size, "the crowd of controllers had a table of its own")
        }
    }

    /** One ACK frame acknowledging `packets[i]` packets of `ccs[i]`, the controllers taking turns (one packet of each per round). */
    private fun ackInTurns(
        l: ConnectionLossListener,
        ccs: List<io.kuicksilver.quic.CongestionController>,
        packets: IntArray,
        now: TimeMark,
    ) {
        l.onAckFrameStart()
        val e = CongestionEvent()
        for (round in 0 until packets.max()) {
            for (i in ccs.indices) {
                if (round >= packets[i]) continue
                e.kind = CongestionKind.Acked
                e.bytes = 1200
                e.sentTime = t0
                e.now = now
                e.pathId = 0
                e.cc = ccs[i]
                l.onCongestion(e)
            }
        }
        l.onAckProcessed(now)
    }

    /**
     * Four controllers in turns, in the frame right after a crowd's: the crowd's table stays (emptied), but four are told apart
     * by the scan, so a controller's repeat finds its own slot; a lookup in the table would take it for a new one and read its
     * state after its earlier packets as the state before the frame.
     */
    @Test fun fourControllersAfterACrowdAreFoundByTheScan() {
        withListener { l ->
            val crowd = List(20) { NewReno(1200).also { it.onPacketSent(t0, 1200) } }
            ackInTurns(l, crowd, IntArray(20) { 1 }, t0 + 40.milliseconds)
            assertTrue(l.priorTableForTest, "the crowd's table stays for the next frame")
            val ccs = List(4) { NewReno(1200) }
            val packets = intArrayOf(10, 10, 5, 10)
            for (i in ccs.indices) repeat(packets[i]) { ccs[i].onPacketSent(t0, 1200) }
            ackInTurns(l, ccs, packets, t0 + 50.milliseconds)
            assertEquals(listOf(24_000L, 24_000L, 12_000L, 24_000L), ccs.map { it.cwnd })
        }
    }

    /**
     * The room for the controllers of one frame goes when the connection settles idle ([ConnectionLossListener.onIdle]): a
     * crowd's room (more slots, a table) asks the space to settle, and then all of it goes, the few scanned slots too; the
     * next crowd makes it again and is judged as before.
     */
    @Test fun theRoomOfACrowdOfControllersGoesWhenTheConnectionSettlesIdle() {
        withListener { l ->
            l.onAckFrameStart()
            val e = CongestionEvent()
            for (cc in List(20) { NewReno(1200).also { it.onPacketSent(t0, 1200) } }) {
                e.kind = CongestionKind.Acked
                e.bytes = 1200
                e.sentTime = t0
                e.now = t0 + 50.milliseconds
                e.pathId = 0
                e.cc = cc
                l.onCongestion(e)
            }
            l.onAckProcessed(t0 + 50.milliseconds)
            assertTrue(l.holdsIdleRoom(), "the room of 20 controllers asks the space to settle")
            l.onIdle()
            assertFalse(l.holdsIdleRoom())
            assertEquals(0, l.priorCapacityForTest)
            assertFalse(l.priorTableForTest)
            ackInTurns(l, List(2) { NewReno(1200).also { it.onPacketSent(t0, 1200) } }, intArrayOf(1, 1), t0 + 60.milliseconds)
            assertEquals(4, l.priorCapacityForTest, "a frame of two makes the scanned slots")
            assertFalse(l.holdsIdleRoom(), "which do not ask the space to settle")
            l.onIdle() // but go when it does
            assertEquals(0, l.priorCapacityForTest)
            // a crowd after the room went: made again, and each controller still judged by its own state before the frame
            val ccs = List(6) { NewReno(1200) }
            val packets = intArrayOf(10, 5, 5, 5, 5, 10)
            for (i in ccs.indices) repeat(packets[i]) { ccs[i].onPacketSent(t0, 1200) }
            l.onAckFrameStart()
            for (round in 0 until 10) {
                for (i in ccs.indices) {
                    if (round >= packets[i]) continue
                    e.kind = CongestionKind.Acked
                    e.bytes = 1200
                    e.sentTime = t0
                    e.now = t0 + 90.milliseconds
                    e.pathId = 0
                    e.cc = ccs[i]
                    l.onCongestion(e)
                }
            }
            l.onAckProcessed(t0 + 90.milliseconds)
            assertTrue(l.priorTableForTest)
            assertEquals(listOf(24_000L, 12_000L, 12_000L, 12_000L, 12_000L, 24_000L), ccs.map { it.cwnd })
        }
    }

    @Test fun theRoomForManyControllersOfOneFrameIsGivenBackAfterASmallerOne() {
        withListener { l ->
            val many = List(20) { NewReno(1200).also { it.onPacketSent(t0, 1200) } }
            l.onAckFrameStart()
            val e = CongestionEvent()
            for (cc in many) {
                e.kind = CongestionKind.Acked
                e.bytes = 1200
                e.sentTime = t0
                e.now = t0 + 50.milliseconds
                e.pathId = 0
                e.cc = cc
                l.onCongestion(e)
            }
            l.onAckProcessed(t0 + 50.milliseconds)
            assertTrue(l.priorCapacityForTest >= 20, "room for the frame's 20 controllers")
            assertTrue(l.priorTableForTest, "found through a table")
            val one = NewReno(1200)
            one.onPacketSent(t0, 1200)
            ackFrame(l, one, 1, t0, t0 + 60.milliseconds) // its start still sees the 20 of the frame before: kept
            ackFrame(l, one, 0, t0, t0 + 70.milliseconds)
            assertEquals(4, l.priorCapacityForTest, "given back after a frame of one controller")
            assertFalse(l.priorTableForTest, "and the table with it")
        }
    }

    @Test fun congestionAvoidanceDoesNotGrowOnAFifthOfTheWindowUnused() {
        // congestion avoidance with 80 % of the window in flight: 12 000 bytes unused are far more than a burst, the sender is
        // application-limited (quic-go: available bytes > 3 datagrams), so the window must not grow
        withListener { l ->
            val cc = NewReno(1200)
            var t = t0
            while (cc.cwnd < 120_000L) {
                cc.onPacketSent(t, 1200)
                cc.onAck(t + 50.milliseconds, t, 1200, 50.milliseconds, false)
                t += 1.milliseconds
            }
            cc.onPacketSent(t, 1200)
            cc.onLoss(t + 50.milliseconds, 1200, t, false) // congestion avoidance at 60 000
            val cwnd = cc.cwnd
            t += 100.milliseconds
            repeat(40) { cc.onPacketSent(t, 1200) }
            ackFrame(l, cc, 40, t, t + 50.milliseconds)
            assertEquals(cwnd, cc.cwnd, "48 000 of 60 000 in flight")
        }
    }

    /** NewReno in congestion avoidance at 60 000 bytes. */
    private fun inCongestionAvoidance(): Pair<NewReno, TimeMark> {
        val cc = NewReno(1200)
        var t = t0
        while (cc.cwnd < 120_000L) {
            cc.onPacketSent(t, 1200)
            cc.onAck(t + 50.milliseconds, t, 1200, 50.milliseconds, false)
            t += 1.milliseconds
        }
        cc.onPacketSent(t, 1200)
        cc.onLoss(t + 50.milliseconds, 1200, t, false)
        return cc to t + 100.milliseconds
    }

    @Test fun twoDatagramsOfTheWindowUnusedDoNotGrowIt() {
        // RFC 9002 section 7.8: "When bytes in flight is smaller than the congestion window and sending is not pacing limited, the
        // congestion window is underutilized ... SHOULD NOT be increased". quic-go's margin of three unused datagrams grew it here
        withListener { l ->
            val (cc, t) = inCongestionAvoidance()
            val cwnd = cc.cwnd
            val sent = (cwnd / 1200 - 2).toInt()
            repeat(sent) { cc.onPacketSent(t, 1200) }
            ackFrame(l, cc, sent, t, t + 50.milliseconds)
            assertEquals(cwnd, cc.cwnd, "two datagrams of room were left unused")
        }
    }

    @Test fun slowStartWithAThirdOfTheWindowUnusedDoesNotGrow() {
        // quic-go's slow-start rule (more than half the window in flight) grew it here too
        withListener { l ->
            val cc = NewReno(1200)
            repeat(7) { cc.onPacketSent(t0, 1200) } // 8 400 of 12 000
            ackFrame(l, cc, 7, t0, t0 + 50.milliseconds)
            assertEquals(12_000L, cc.cwnd)
        }
    }

    @Test fun aSenderHeldBackByThePacerIsNotApplicationLimited() {
        // section 7.8: "A sender SHOULD NOT consider itself application limited if it would have fully utilized the congestion
        // window without pacing delay": the active path's sender ended its last poll with data left
        withCore { c, l ->
            val cc = c.cc
            val before = cc.cwnd
            repeat(3) { cc.onPacketSent(t0, 1200) }
            c.builder.appLimited = false
            ackFrame(l, cc, 3, t0, t0 + 50.milliseconds)
            assertTrue(cc.cwnd > before, "pacing-limited: the window grows (${cc.cwnd})")
            val grown = cc.cwnd
            repeat(3) { cc.onPacketSent(t0, 1200) }
            c.builder.appLimited = true
            ackFrame(l, cc, 3, t0, t0 + 60.milliseconds)
            assertEquals(grown, cc.cwnd, "application-limited: it does not")
        }
    }

    /** A controller with room for 100 000 bytes that paces them at 100 kB/s in bursts of 12 000. */
    private class SlowPacing(
        val inner: NewReno = NewReno(1200),
    ) : io.kuicksilver.quic.CongestionController by inner {
        override val cwnd: Long = 100_000

        override fun pacingRate(smoothedRtt: kotlin.time.Duration): Long = 100_000

        override val sendQuantum: Int = 12_000
    }

    /** A confirmed client with [SlowPacing] and nothing in flight, polled once after [prepare]. */
    private fun afterOnePoll(
        prepare: (ConnectionCore) -> Unit,
        check: (ConnectionCore) -> Unit,
    ) {
        val p =
            io.kuicksilver.quic
                .CorePair(clientQuic = io.kuicksilver.quic.quicConfig { congestionController = { SlowPacing() } })
        val batch = io.kuicksilver.quic.PacketBatch(64)
        try {
            assertTrue(p.handshake())
            p.runUntil(2000.milliseconds) { p.client.state == io.kuicksilver.quic.ConnectionState.Confirmed }
            p.runUntil(1000.milliseconds) { false }
            assertEquals(0L, p.client.cc.bytesInFlight)
            prepare(p.client)
            assertTrue(p.client.poll(batch, p.now) in 1..12, "one burst")
            check(p.client)
        } finally {
            batch.close()
            p.close()
        }
    }

    private fun write(
        c: ConnectionCore,
        bytes: Int,
    ) = assertEquals(bytes, c.writeStream(c.openStream(true), ByteArray(bytes), 0, bytes, false))

    /**
     * The other side of "would have fully utilized the congestion window without pacing delay": what the pacer holds counts only when
     * it would have filled the window. 30 000 bytes in a window of 100 000 do not, whether the pacer lets them go at once or not.
     */
    @Test fun aPacerWaitOfTooLittleDataForTheWindowIsApplicationLimited() {
        afterOnePoll({ write(it, 30_000) }) { c ->
            assertTrue(c.streams.unsentBytes > 10_000, "the pacer holds the rest: ${c.streams.unsentBytes}")
            assertTrue(c.builder.appLimited, "in flight and waiting, a third of the window")
        }
        afterOnePoll({ write(it, 120_000) }) { c ->
            assertFalse(c.builder.appLimited, "without the pacer the window would be full")
        }
    }

    @Test fun aWaitOfDataForTheWindowToWithinADatagramUsesIt() {
        // section 7 lets a window be used to within one datagram: 99 000 of 100 000 bytes (with the packets' own overhead)
        afterOnePoll({ write(it, 99_000) }) { c -> assertFalse(c.builder.appLimited) }
        afterOnePoll({ write(it, 80_000) }) { c -> assertTrue(c.builder.appLimited) }
    }

    /** A sender with [bytes] of DATAGRAMs queued; it says so as the connection's own queue does, or gives the answer of [says]. */
    private class Queued(
        var bytes: Int,
        val says: ((Int) -> Long)? = null,
    ) : io.kuicksilver.quic.DatagramSender {
        override fun pendingBytes(): Long = if (says == null) bytes.toLong() else says(bytes)

        override fun hasPending(): Boolean = bytes > 0

        override fun onTransmit(packet: io.kuicksilver.quic.DatagramPacketWriter) {
            if (bytes > 0 && packet.remaining >= 1000 && packet.write(ByteArray(1000), 0, 1000, 1L)) bytes -= 1000
        }
    }

    @Test fun datagramsWaitingForThePacerCountTowardsTheWindow() {
        afterOnePoll({ it.datagramSender = Queued(30_000) }) { c -> assertTrue(c.builder.appLimited) }
        afterOnePoll({ it.datagramSender = Queued(120_000) }) { c -> assertFalse(c.builder.appLimited) }
    }

    /** What an application's sender may answer to `DatagramSender.pendingBytes`: nothing known, a source without an end, less than nothing. */
    @Test fun anApplicationsDatagramSenderMayTellHowMuchWaits() {
        val unknown =
            object : io.kuicksilver.quic.DatagramSender {
                override fun onTransmit(packet: io.kuicksilver.quic.DatagramPacketWriter) {}
            }
        assertEquals(-1L, unknown.pendingBytes(), "the default")
        afterOnePoll({ it.datagramSender = Queued(120_000) { -1 } }) { c ->
            assertTrue(c.builder.appLimited, "unknown: one datagram counts")
        }
        afterOnePoll({ it.datagramSender = Queued(120_000) { Long.MIN_VALUE } }) { c -> assertTrue(c.builder.appLimited) }
        afterOnePoll({
            write(it, 30_000)
            it.datagramSender = Queued(120_000) { Long.MAX_VALUE }
        }) { c -> assertFalse(c.builder.appLimited, "no overflow next to the stream data") }
    }

    /** The answer is a hint: a sender that throws there counts as one that does not know, and its connection goes on. */
    @Test fun negative_aDatagramSenderThatThrowsWhenAskedKeepsItsConnection() {
        var asked = 0
        val sender =
            Queued(120_000) {
                asked++
                throw IllegalStateException("planted: pending bytes")
            }
        afterOnePoll({ it.datagramSender = sender }) { c ->
            assertEquals(1, asked)
            assertTrue(c.builder.appLimited)
            assertEquals(io.kuicksilver.quic.ConnectionState.Confirmed, c.state)
            assertTrue(sender.bytes < 120_000, "its datagrams go")
        }
    }

    @Test fun dataWaitingForApplicationKeysIsApplicationLimited() {
        // before 1-RTT (or 0-RTT) keys, Application data cannot use the window: handshake ACKs must not grow it on its account
        val p = io.kuicksilver.quic.CorePair()
        val batch = io.kuicksilver.quic.PacketBatch(16)
        try {
            val c = p.client
            c.testInjectMaxData = 1 // a frame that waits for 1-RTT keys
            c.poll(batch, p.now)
            assertTrue(c.writeKeys[3] == null, "no 1-RTT keys yet")
            assertTrue(c.builder.appLimited, "nothing the window could carry was left")
        } finally {
            batch.close()
            p.close()
        }
    }
}
