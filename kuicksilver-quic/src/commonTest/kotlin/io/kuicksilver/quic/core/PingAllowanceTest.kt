// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.OneRttFeed
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Which PING-only packets cost a glitch token (RFC 9000 section 21.9). A receiver that sends only acknowledgements adds a PING to some
 * of them, so that they are acknowledged in turn (section 13.2.4): free, whatever the RTT. A PING flood is not, with or without an ACK
 * frame that acknowledges nothing of ours.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class PingAllowanceTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A link with a one-way delay of its own, so that many acknowledgements leave within one RTT ([CorePair.step] has one per tick). */
    private class Link(
        val p: CorePair,
        val oneWay: Duration,
        val lose: () -> Boolean = { false },
        val reverse: Int = 1,
    ) {
        private val up = ArrayDeque<Pair<TimeMark, ByteArray>>()
        private val down = ArrayDeque<Pair<TimeMark, ByteArray>>()
        private val held = ArrayList<ByteArray>()

        fun send(
            core: ConnectionCore,
            toServer: Boolean,
        ) {
            while (true) {
                p.batch.clear()
                val n = core.poll(p.batch, p.now)
                for (i in 0 until n) {
                    val b = p.batch.buffer(i).toByteArray(p.batch.length(i))
                    if (!toServer) {
                        if (!lose()) down += (p.now + oneWay) to b
                    } else {
                        // acknowledgements overtake each other: [reverse] at a time arrive newest first
                        held += b
                        if (held.size == reverse) {
                            held.asReversed().forEach { up += (p.now + oneWay) to it }
                            held.clear()
                        }
                    }
                }
                if (n == 0) return
            }
        }

        fun deliver(
            core: ConnectionCore,
            toServer: Boolean,
        ): Int {
            val q = if (toServer) up else down
            var n = 0
            while (q.isNotEmpty() && q.first().first <= p.now) {
                val d = q.removeFirst().second
                val b = PacketBuffer.of(d)
                try {
                    val from = if (toServer) CoreFixtures.clientAddr else CoreFixtures.serverAddr
                    core.handleDatagram(b, d.size, from, Ecn.NotEct, p.now)
                } finally {
                    b.close()
                }
                n++
            }
            return n
        }
    }

    /** A download whose client adds [frames] to every packet that acknowledges something, until [pings] left; the server's glitches. */
    private fun download(
        rtt: Duration,
        tick: Duration,
        pings: Int = 2500,
        lossRate: Double = 0.0,
        reverse: Int = 1,
        frames: ByteArray = byteArrayOf(PING),
    ) {
        val p = CorePair(clientQuic = CoreFixtures.wideWindows, serverQuic = CoreFixtures.wideWindows)
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val server = p.server!!
            val rnd = Random(7)
            val link = Link(p, rtt / 2, { rnd.nextDouble() < lossRate }, reverse)
            val id = server.openStream(bidi = false, StreamPriority.Default)
            val data = ByteArray(4096)
            val buf = ByteArray(65536)
            var sent = 0
            val end = p.now + 300.seconds
            while (sent < pings && p.now < end && p.closedReason(p.serverEvents) == null) {
                if (server.nextTimeoutOrNever() <= p.now) server.onTimeout(p.now)
                if (p.client.nextTimeoutOrNever() <= p.now) p.client.onTimeout(p.now)
                link.deliver(server, toServer = true)
                p.drainEvents(server, p.serverEvents)
                if (p.closedReason(p.serverEvents) != null) break
                server.writeStream(id, data, 0, data.size, false)
                link.send(server, toServer = false)
                if (link.deliver(p.client, toServer = false) > 0 && p.client.testInjectFrames.isEmpty()) {
                    p.client.testInjectFrames += ONE_RTT to frames
                    sent++
                }
                do {
                    val n = p.client.readStream(id, buf, 0, buf.size)
                } while (n > 0)
                p.drainEvents(p.client, p.clientEvents)
                link.send(p.client, toServer = true)
                p.advance(tick)
            }
            assertNull(p.closedReason(p.serverEvents), "RTT $rtt: closed after $sent packets with an acknowledgement and more")
            assertEquals(pings, sent)
            assertEquals(0L, server.stats.glitchTokensSpent, "RTT $rtt: what a receiver adds to its acknowledgements")
        }
    }

    @Test fun pingsBesideAcknowledgementsOfADownloadAreFree() = download(rtt = 40.milliseconds, tick = 1.milliseconds)

    @Test fun pingsBesideAcknowledgementsAreFreeAtALoopbackRtt() = download(rtt = 50.microseconds, tick = 10.microseconds)

    @Test fun pingsBesideAcknowledgementsAreFreeAtASatelliteRtt() = download(rtt = 600.milliseconds, tick = 5.milliseconds)

    @Test fun pingsBesideReorderedAcknowledgementsUnderLossAreFree() =
        download(rtt = 40.milliseconds, tick = 1.milliseconds, lossRate = 0.03, reverse = 8)

    /**
     * A receiver that repeats all its limits beside each acknowledgement (RFC 9000 section 13.3 wants it only after a loss): 21,000
     * frames that raise nothing, more than the allowance holds, in some 70 ms.
     */
    @Test fun limitsRepeatedBesideAcknowledgementsAreFree() =
        download(rtt = 50.microseconds, tick = 10.microseconds, pings = 7000, frames = LIMITS)

    @Test fun limitsRepeatedBesideReorderedAcknowledgementsUnderLossAreFree() =
        download(rtt = 40.milliseconds, tick = 1.milliseconds, lossRate = 0.03, reverse = 8, frames = LIMITS)

    /** One small packet with a PING every [gap], each with [ackOf]'s ACK frame; the PINGs it took to be closed, or null. */
    private fun flood(
        gap: Duration,
        count: Int,
        ackOf: (ConnectionCore) -> Long? = { null },
    ): Int? {
        val p = CorePair()
        return p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            for (i in 1..count) {
                val pn = ackOf(p.client)
                val ack = if (pn == null) byteArrayOf() else byteArrayOf(0x02, (0x40 or (pn shr 8).toInt()).toByte(), pn.toByte(), 0, 0, 0)
                p.client.testInjectFrames += ONE_RTT to ack + byteArrayOf(PING)
                p.step()
                assertTrue(p.client.testInjectFrames.isEmpty(), "PING $i was sent")
                p.drainEvents(p.server!!, p.serverEvents)
                val closed = p.closedReason(p.serverEvents)
                if (closed != null) {
                    assertTrue(closed.message!!.contains("excessive peer activity (0x1="), closed.message)
                    return@use i
                }
                p.advance(gap)
            }
            null
        }
    }

    @Test fun negative_aPingFloodIsClosedAtATinyRtt() {
        // no ACK frame at all: only the window is free, 80 a second
        val n = assertNotNull(flood(100.microseconds, 3000), "a flood of 10,000 PINGs a second")
        assertTrue(n in 1000..1200, "closed after $n")
    }

    @Test fun negative_anAckOfNothingNewBuysNoPing() {
        var first = -1L
        val n =
            flood(1.milliseconds, 3000) { c ->
                if (first < 0) {
                    first =
                        c.loss
                            .space(SpaceId.Application)
                            .ack.largestReceived
                }
                first
            }
        assertTrue(assertNotNull(n, "PINGs with the same ACK again and again") in 1000..1300, "closed after $n")
    }

    @Test fun negative_acknowledgingOurAcknowledgementsBuysNoPing() {
        // each PING makes us send ACK-only packets; acknowledging those must not pay for the next PING
        val n =
            flood(1.milliseconds, 3000) { c ->
                c.loss
                    .space(SpaceId.Application)
                    .ack.largestReceived
            }
        assertTrue(assertNotNull(n, "PINGs that acknowledge our ACK-only packets") in 1000..1300, "closed after $n")
    }

    /** The same with QUIC packets of exactly [packet] bytes: PING and PADDING. */
    private fun paddedFlood(
        gap: Duration,
        count: Int,
        packet: Int,
    ): Int? {
        val p = CorePair()
        return p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            OneRttFeed(p).flood(count, gap, packet, byteArrayOf(PING))
        }
    }

    /** RFC 9000 section 14.4: PING and PADDING up to a full datagram (path MTU discovery, probing for bandwidth) have room of their own. */
    @Test fun paddedProbesAreFreeFrom1200Bytes() {
        assertNull(paddedFlood(1.milliseconds, 1500, packet = 1200), "1200 bytes probe the path")
        val n = paddedFlood(1.milliseconds, 1500, packet = 1199)
        assertTrue(assertNotNull(n, "1199 bytes are a PING-only packet as any") in 1000..1300, "closed after $n")
    }

    /** RFC 9000 section 21.9: padding does not make a flood productive. */
    @Test fun negative_aFloodOfPaddedProbesIsClosed() {
        val n = assertNotNull(paddedFlood(10.microseconds, 20_000, packet = 1250), "100,000 padded PINGs a second")
        val free = PingAllowance.PADDED_BURST + 1000
        assertTrue(n in free..free + 1500, "closed after $n")
    }

    /** What the widest honest probing takes: a gigabit path filled for 150 ms every three seconds; a quic-go MTU probe per five RTTs of 50 us. */
    @Test fun probingAPathFitsThePaddedAllowance() {
        val bandwidth = PingAllowance()
        val mtu = PingAllowance()
        var now = TimeMark(1_000_000_000L)
        repeat(20) { cycle ->
            repeat(12_000) { assertTrue(bandwidth.covers(now + 12.microseconds * it, 0, size = 1452), "burst $cycle, probe $it") }
            repeat(12_000) { assertTrue(mtu.covers(now + 250.microseconds * it, 0, size = 1300), "MTU probe $it") }
            now += 3.seconds
        }
        assertTrue(mtu.covers(now, 0) && mtu.covers(now, 0) && !mtu.covers(now, 0), "small ones are counted apart")
    }

    /** A quiet time does not add up: after it the burst is free and no more. */
    @Test fun negative_aPacedAllowanceSavesNoMoreThanItsBurst() {
        val a = PacedAllowance(perSecond = 10, burst = 5)
        val t0 = TimeMark(1_000_000_000L)
        assertEquals(2, a.excess(t0, 7))
        assertEquals(1, a.excess(t0 + 100.milliseconds, 2), "one came back")
        assertEquals(3, a.excess(t0 + 60.seconds, 8))
        assertEquals(2, a.excess(t0 + 50.seconds, 2), "a clock that went back gives nothing and takes nothing")
    }

    /** One free frame for each step of ours, kept up to a bound; the paced ones come after. */
    @Test fun negative_ourProgressBuysOneControlFrameEachUpToABound() {
        val a = ControlAllowance()
        val now = TimeMark(1_000_000_000L)
        assertEquals(0, a.excess(now, ControlAllowance.BURST + 3, progress = 3, open = 0))
        assertEquals(1, a.excess(now, 3, progress = 5, open = 0))
        assertEquals(1, a.excess(now, 1, progress = 1, open = 0), "streams taken back")
        assertEquals(0, a.excess(now, 1, progress = 2, open = 0))
        assertEquals(1, a.excess(now, ControlAllowance.CREDIT + 1, progress = 1_000_000, open = 0))
        assertEquals(0, a.excess(now, 1, progress = 1_060_000, open = 60_000), "as many as streams are open")
        assertEquals(1, a.excess(now, 60_000, progress = 1_060_000, open = 0), "still there once they closed")
    }

    @Test fun probePairsAndKeepAlivesFitTheWindow() {
        val a = PingAllowance()
        var now = TimeMark(1_000_000_000L)
        repeat(10_000) {
            assertTrue(a.covers(now, 0), "first probe")
            assertTrue(a.covers(now + 10.microseconds, 0), "second probe")
            now += PingAllowance.WINDOW // no probe timeout is shorter: it includes our max_ack_delay
        }
        assertTrue(a.covers(now, 0) && a.covers(now, 0) && !a.covers(now + PingAllowance.WINDOW - 1.microseconds, 0))
    }

    @Test fun negative_acknowledgedPacketsBuyOnePingEachUpToABound() {
        val a = PingAllowance()
        val now = TimeMark(1_000_000_000L)
        assertTrue(a.covers(now, 0) && a.covers(now, 0) && !a.covers(now, 0))
        repeat(3) { assertTrue(a.covers(now, 3), "one of three") }
        assertTrue(!a.covers(now, 3))
        var bought = 0
        while (a.covers(now, 1_000_000)) bought++
        assertEquals(PingAllowance.CREDIT, bought, "a long transfer leaves a bounded credit")
    }

    private companion object {
        /** MAX_STREAMS for both types and MAX_DATA, each of zero. */
        val LIMITS = byteArrayOf(0x12, 0, 0x13, 0, 0x10, 0)

        const val ONE_RTT = 3
        const val PING: Byte = 1
    }
}
