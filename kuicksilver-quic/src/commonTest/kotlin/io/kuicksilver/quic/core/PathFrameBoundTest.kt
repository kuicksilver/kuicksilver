// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Bbr
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.PathFailureReason
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicLimits
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.endpoint.EndpointPair
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * PATH_CHALLENGE and PATH_RESPONSE leave with the congestion window full, up to a bound of unacknowledged packets per controller
 * (`QuicLimits.pathFramePackets`); past it they wait for the window as everything else does (RFC 9000 section 8.2.2: "MUST NOT delay
 * transmission of a packet containing a PATH_RESPONSE frame unless constrained by congestion control"). Over the connection they are
 * limited whatever the windows (`QuicLimits.pathFramePacketsPerConnection`).
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class PathFrameBoundTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What one controller may have unacknowledged here: the bound, and a window of 12000 bytes in full datagrams. */
    private val perController = 32 + 10

    /** The same with one controller in use, and the probes of the PTOs that back off meanwhile. */
    private val stored = perController + 24

    /** `QuicLimits.pathFramePacketsPerConnection`, a window of 12000 bytes, and the probes of the PTOs meanwhile. */
    private val storedInAll = 256 + 10 + 24

    private fun connected(
        serverQuic: QuicConfig = QuicConfig.Default,
        serverLocal: InetSocketAddress? = null,
    ): Triple<EndpointPair, ConnectionCore, ConnectionCore> {
        val p = EndpointPair(serverQuic = serverQuic)
        p.serverLocal = serverLocal
        val c = p.connect()
        assertTrue(p.confirmed(c))
        repeat(30) { p.step() }
        return Triple(p, c, p.server.connections().single())
    }

    private fun ConnectionCore.storedPackets() = loss.storedPackets(SpaceId.Application)

    /** From now on the ACK frame that leads a 1-RTT packet of the client reaches the server as PADDING. */
    private fun EndpointPair.withoutClientAcks(s: ConnectionCore) {
        filterToServer = { _, b ->
            if (b[0].toInt() and 0x80 == 0) blankAck(b, 1 + s.localCid.length + (b[0].toInt() and 3) + 1)
            true
        }
    }

    private fun blankAck(
        b: ByteArray,
        at: Int,
    ) {
        val type = b[at].toInt()
        if (type != 2 && type != 3) return
        var i = at + 1

        fun varint(): Long {
            val n = 1 shl (b[i].toInt() and 0xff shr 6)
            var v = (b[i].toInt() and 0x3f).toLong()
            for (k in 1 until n) v = v shl 8 or (b[i + k].toInt() and 0xff).toLong()
            i += n
            return v
        }
        varint()
        varint()
        val ranges = varint().toInt()
        repeat(1 + 2 * ranges + if (type == 3) 3 else 0) { varint() }
        b.fill(0, at, i)
    }

    /** The client challenges the server in every [every]th round, for [rounds] or until the server closes; the most packets it stored. */
    private fun EndpointPair.challenge(
        c: ConnectionCore,
        s: ConnectionCore,
        rounds: Int,
        every: Int = 1,
        before: (Int) -> Unit = {},
    ): Int {
        var most = 0
        var k = 0
        while (k < rounds && closed(s) == null) {
            before(k)
            if (k++ % every == 0) c.testInjectPathChallenges = 1
            step()
            most = maxOf(most, s.storedPackets())
            assertNull(s.recoveryViolationForTest(), "round $k")
        }
        return most
    }

    /** The client acknowledges the one oldest packet the server stores, whatever else it received: an ACK frame of its own. */
    private fun ConnectionCore.acknowledgeOldest(s: ConnectionCore) {
        val sent = s.loss.space(SpaceId.Application).sent
        if (sent.isEmpty()) return
        val pn = sent.pnAt(sent.start)
        testInjectFrames +=
            3 to byteArrayOf(2, (0x80 or (pn shr 24).toInt()).toByte(), (pn shr 16).toByte(), (pn shr 8).toByte(), pn.toByte(), 0, 0, 0)
    }

    private fun assertProtocolViolation(
        p: EndpointPair,
        s: ConnectionCore,
    ) = assertEquals(TransportError.PROTOCOL_VIOLATION, assertIs<QuicException.ConnectionLost.TransportClosed>(p.closed(s)).code)

    /** With 32 unacknowledged responses out and more waiting: the bound holds the active path's frames. */
    private fun EndpointPair.untilHeld(
        c: ConnectionCore,
        s: ConnectionCore,
    ) {
        withoutClientAcks(s)
        challenge(c, s, 40)
        assertTrue(s.holdsPathFrames(s.path) && s.paths.responses > 0, "${s.paths.responses} responses wait")
    }

    /** Challenges answered but never acknowledged: the packets kept are bounded, and the responses that wait then end the connection. */
    @Test fun negative_unacknowledgedPathResponsesStayBounded() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.withoutClientAcks(s)
            val most = p.challenge(c, s, 3000)
            assertTrue(most <= stored, "$most packets stored, ${s.pathResponsesSentForTest} responses sent")
            assertProtocolViolation(p, s)
            assertEquals(0, s.paths.responses, "nothing waits on a closing connection")
        }
    }

    /** The same below the rate that costs glitch tokens faster than they come back: the packets kept stay bounded all the same. */
    @Test fun negative_slowUnacknowledgedPathResponsesStayBounded() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.withoutClientAcks(s)
            val most = p.challenge(c, s, 20_000, every = 4)
            assertTrue(most <= stored, "$most packets stored, ${s.pathResponsesSentForTest} responses sent")
            assertTrue(s.paths.responses <= Paths.MAX_RESPONSES)
        }
    }

    /** With glitch protection off the queue's own bound ends it. */
    @Test fun negative_unacknowledgedPathResponsesStayBoundedWithoutGlitchProtection() {
        val (p, c, s) = connected(quicConfig { expert { glitchProtection = false } })
        p.use { _ ->
            p.withoutClientAcks(s)
            val most = p.challenge(c, s, 20_000)
            assertTrue(most <= stored, "$most packets stored, ${s.pathResponsesSentForTest} responses sent")
            assertNotNull(p.closed(s), "${s.paths.responses} responses wait")
        }
    }

    /** Challenges from an address the connection does not use count the same way. */
    @Test fun negative_unacknowledgedPathResponsesOnOtherPathsStayBounded() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.withoutClientAcks(s)
            p.clientListensOnSource = false
            val most = p.challenge(c, s, 3000) { p.clientSource = InetSocketAddress("10.0.0.7", 40007) }
            // the other path has a window and a count of its own
            assertTrue(most <= 2 * stored, "$most packets stored, ${s.pathResponsesSentForTest} responses sent")
        }
    }

    /** A response owed from another local address than its path's waits at the bound as well, and leaves from there afterwards. */
    @Test fun negative_aResponseOwedFromAnotherLocalAddressWaitsAtTheBound() {
        val other = InetSocketAddress("192.0.2.11", 443)
        val (p, c, s) = connected(serverLocal = InetSocketAddress("192.0.2.10", 443))
        p.use { _ ->
            p.untilHeld(c, s)
            assertTrue(s.cids.hasSparePeer() && s.cids.canRetireOneMore(), "only the bound may hold it")
            p.serverLocal = other
            c.testInjectPathChallenges = 1
            p.step()
            assertEquals(1, s.path.strayResponses, "it waits")
            assertTrue(other !in p.serverSentLocal)
            p.filterToServer = { _, _ -> true }
            repeat(100) { p.step() }
            assertEquals(0, s.paths.responses, "none waits")
            assertTrue(other in p.serverSentLocal, "it left from the address the challenge reached")
            assertNull(p.closed(s))
        }
    }

    /** With acknowledgements that open the window again nothing waits: the count over the connection bounds the packets kept. */
    @Test fun negative_pathResponsesAcknowledgedOldestFirstStayBounded() {
        for (cc in listOf<() -> CongestionController>({ Cubic() }, { NewReno() }, { Bbr() })) {
            for (every in listOf(2, 3, 5, 10)) {
                for (glitches in listOf(true, false)) {
                    val (p, c, s) =
                        connected(
                            quicConfig {
                                congestionController = cc
                                expert { glitchProtection = glitches }
                            },
                        )
                    p.use { _ ->
                        p.withoutClientAcks(s)
                        var most = 0
                        var k = 0
                        while (k < 20_000 && p.closed(s) == null) {
                            if (k++ % every == 0) c.acknowledgeOldest(s) else c.testInjectPathChallenges = 1
                            p.step()
                            most = maxOf(most, s.storedPackets())
                            assertNull(s.recoveryViolationForTest(), "round $k")
                        }
                        val run = "${cc()::class.simpleName}, an ACK every $every rounds, glitch protection $glitches"
                        assertTrue(most <= storedInAll, "$run: $most packets stored after $k rounds")
                        // with an ACK for each response nothing piles up
                        if (every > 2) assertProtocolViolation(p, s)
                    }
                }
            }
        }
    }

    /** The server's own challenges, with the same acknowledgements and a client that moves between two addresses. */
    @Test fun negative_pathChallengesAcknowledgedOldestFirstStayBounded() {
        for (every in listOf(7, 30, 90)) {
            val (p, c, s) = connected()
            p.use { _ ->
                p.withoutClientAcks(s)
                val id = c.openStream(true)
                var most = 0
                var k = 0
                while (k < 20_000 && p.closed(s) == null) {
                    p.clientSource = if (k / 20 % 2 == 0) InetSocketAddress("10.0.0.1", 40001) else p.clientAddr
                    if (k % 20 == 0) c.writeStream(id, ByteArray(1), 0, 1, false)
                    if (k++ % every == 0) c.acknowledgeOldest(s)
                    p.step()
                    most = maxOf(most, s.storedPackets())
                    assertNull(s.recoveryViolationForTest(), "round $k")
                }
                assertTrue(
                    most <= storedInAll,
                    "an ACK every $every rounds: $most packets stored, ${s.pathChallengesSentForTest} challenges sent",
                )
            }
        }
    }

    /** The count over the connection is exact: at the limit it goes on, one packet above it closes, and only with a packet of the peer. */
    @Test fun negative_theConnectionClosesAboveItsLimitOfPathFramePackets() {
        val (p, c, s) = connected(quicConfig { limits = QuicLimits(pathFramePacketsPerConnection = 5) })
        p.use { _ ->
            p.withoutClientAcks(s)
            p.challenge(c, s, 5)
            assertEquals(5, s.loss.pathFramePackets)
            repeat(3) {
                c.testInjectFrames += 3 to byteArrayOf(1)
                p.step()
            }
            assertNull(p.closed(s), "at the limit")
            c.testInjectPathChallenges = 1
            p.step()
            assertNull(p.closed(s), "the sixth response left")
            assertEquals(6, s.loss.pathFramePackets)
            c.testInjectFrames += 3 to byteArrayOf(1)
            p.step()
            assertProtocolViolation(p, s)
        }
    }

    /** A packet whose own ACK frame brings the count back under the limit closes nothing. */
    @Test fun negative_anAcknowledgementInTheSamePacketCountsFirst() {
        val (p, c, s) = connected(quicConfig { limits = QuicLimits(pathFramePacketsPerConnection = 5) })
        p.use { _ ->
            p.withoutClientAcks(s)
            p.challenge(c, s, 6)
            assertEquals(6, s.loss.pathFramePackets)
            c.acknowledgeOldest(s)
            p.step()
            assertNull(p.closed(s))
            assertEquals(5, s.loss.pathFramePackets)
        }
    }

    /**
     * While the active path's frames wait, a packet of the client gets at most one ACK-only packet (RFC 9000 section 13.2.1: "MUST NOT
     * send more than one such packet in response to receiving an ack-eliciting packet"), and the budget of a new address is left
     * for its PATH_CHALLENGE. The window has some room, less than a full datagram and than the address's 3x budget.
     */
    @Test fun negative_framesThatWaitAtTheBoundCauseNoAckOnlyPackets() {
        for (room in listOf(300L, 600L, 1000L, 1199L)) {
            val (p, c, s) = connected(quicConfig { congestionController = { FixedWindow() } })
            p.use { _ ->
                p.untilHeld(c, s)
                val id = c.openStream(true)
                val cc = assertIs<FixedWindow>(s.cc)
                cc.cwnd = cc.bytesInFlight + room
                p.clientSource = InetSocketAddress("10.0.0.1", 45000)
                p.clientListensOnSource = false
                repeat(6) { k ->
                    val before = p.serverSent.size
                    c.writeStream(id, ByteArray(1000), 0, 1000, false)
                    val packets = c.packetsSent
                    p.step()
                    val to =
                        p.serverSent
                            .drop(before)
                            .filter { it.first == p.clientSource }
                            .map { it.second.size }
                    val ackOnly = to.count { it < 100 }
                    assertTrue(ackOnly <= c.packetsSent - packets, "room $room, round $k: datagrams of $to bytes")
                    // nor do they bring the ACK forward: the first packet's waits for the second (section 13.2.2)
                    if (k == 0) assertEquals(emptyList(), to, "room $room")
                }
                assertTrue(s.holdsPathFrames(s.path) && s.path.challengePending, "room $room: the challenge waits")
                assertTrue(s.path.amplification.budget() > 1200, "room $room: ${s.path.amplification.budget()} bytes of budget left")
            }
        }
    }

    /**
     * What counts is the datagram that would leave: to a new address the 3x budget (RFC 9000 section 8.1) may allow only a small one,
     * and with that much room in the window its PATH_CHALLENGE leaves at once, past the bound too, and stays inside the window.
     */
    @Test fun negative_aDatagramTheBudgetCutsLeavesWhenItFitsTheWindow() {
        for (room in listOf(500L, 600L, 1000L, 1199L)) {
            val (p, c, s) = connected(quicConfig { congestionController = { FixedWindow() } })
            p.use { _ ->
                p.untilHeld(c, s)
                val id = c.openStream(true)
                val cc = assertIs<FixedWindow>(s.cc)
                cc.cwnd = cc.bytesInFlight + room
                val before = p.serverSent.size
                p.clientSource = InetSocketAddress("10.0.0.1", 45000)
                p.clientListensOnSource = false
                c.writeStream(id, ByteArray(100), 0, 100, false)
                val packets = c.packetsSent
                p.step()
                val to =
                    p.serverSent
                        .drop(before)
                        .filter { it.first == p.clientSource }
                        .map { it.second.size }
                assertEquals(p.clientSource, s.path.remote)
                assertEquals(1, s.path.sentChallengeCount, "room $room: datagrams of $to bytes")
                assertTrue(!s.path.challengePending)
                assertEquals(1, to.size, "room $room: datagrams of $to bytes")
                assertTrue(cc.bytesInFlight <= cc.cwnd, "room $room: ${cc.bytesInFlight} of ${cc.cwnd}")
                repeat(5) {
                    c.writeStream(id, ByteArray(100), 0, 100, false)
                    p.step()
                    assertTrue(cc.bytesInFlight <= cc.cwnd, "room $room: ${cc.bytesInFlight} of ${cc.cwnd}")
                }
                val all = p.serverSent.drop(before).filter { it.first == p.clientSource }
                assertTrue(all.size - 1 <= c.packetsSent - packets, "room $room: datagrams of ${all.map { it.second.size }} bytes")
            }
        }
    }

    /** The active path's next PTO probe carries the responses that wait, though nothing was acknowledged. */
    @Test fun negative_theNextProbeCarriesTheFramesThatWait() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.untilHeld(c, s)
            val pto = s.loss.ptoCount
            val waiting = s.paths.responses
            val sent = s.pathResponsesSentForTest
            while (s.loss.ptoCount == pto) {
                assertEquals(waiting, s.paths.responses, "they wait until the probe")
                p.step()
            }
            assertEquals(0, s.paths.responses, "the probe carried them")
            assertEquals(sent + waiting, s.pathResponsesSentForTest)
            assertTrue(s.holdsPathFrames(s.path), "the bound still holds")
            // the challenge of a new address the same way
            p.clientSource = InetSocketAddress("10.0.0.1", 45000)
            c.writeStream(c.openStream(true), ByteArray(400), 0, 400, false)
            p.step()
            assertTrue(s.path.isRemote(p.clientSource) && s.path.challengePending, "it waits")
            assertEquals(0, s.path.sentChallengeCount)
            val next = s.loss.ptoCount
            assertTrue(p.runUntil { s.loss.ptoCount > next }, "a probe is due")
            assertEquals(1, s.path.sentChallengeCount)
        }
    }

    /** A validation whose challenge waited for the whole period timed out: the anti-amplification limit was not what held it. */
    @Test fun negative_aValidationHeldForItsWholePeriodIsATimeout() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.untilHeld(c, s)
            // probes back off until the next one is further away than a validation period
            assertTrue(p.runUntil(60_000.milliseconds) { s.loss.ptoCount >= 6 }, "probes back off")
            p.clientSource = InetSocketAddress("10.0.0.1", 45000)
            c.writeStream(c.openStream(true), ByteArray(400), 0, 400, false)
            p.step()
            val moved = s.path
            assertTrue(moved.isRemote(p.clientSource) && moved.amplification.budget() >= 1200, "nothing but the bound holds the challenge")

            fun failed() = p.events[s].orEmpty().filterIsInstance<ConnectionEvent.PathFailed>()
            assertTrue(p.runUntil(60_000.milliseconds) { failed().isNotEmpty() }, "the validation ends")
            assertEquals(0, moved.sentChallengeCount, "no challenge left")
            assertEquals(listOf(moved.id to PathFailureReason.ValidationTimeout), failed().map { it.path to it.reason })
        }
    }

    /**
     * A new port every second: each path takes the controller of the one before it, and the count goes with the controller. At most
     * eight controllers are referenced at all (`ConnectionCore.settleRetired`).
     */
    @Test fun negative_unacknowledgedPathResponsesStayBoundedAcrossRebindings() {
        val (p, c, s) = connected(quicConfig { expert { glitchProtection = false } })
        p.use { _ ->
            p.withoutClientAcks(s)
            val id = c.openStream(true)
            val most =
                p.challenge(c, s, 8000, every = 2) { k ->
                    if (k % 110 == 0) {
                        p.clientSource = InetSocketAddress("10.0.0.1", 41000 + k / 110)
                        c.writeStream(id, ByteArray(1), 0, 1, false)
                    }
                }
            assertTrue(most <= 8 * perController + 24, "$most packets stored, ${s.pathResponsesSentForTest} responses sent")
        }
    }

    /** A client that moves between two addresses and acknowledges nothing: the server's own challenges are bounded too. */
    @Test fun negative_unacknowledgedPathChallengesStayBounded() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.withoutClientAcks(s)
            val id = c.openStream(true)
            var most = 0
            for (k in 0 until 3000) {
                p.clientSource = if (k / 20 % 2 == 0) InetSocketAddress("10.0.0.1", 40001) else p.clientAddr
                if (k % 20 == 0 && p.closed(s) == null) c.writeStream(id, ByteArray(1), 0, 1, false)
                p.step()
                most = maxOf(most, s.storedPackets())
                assertNull(s.recoveryViolationForTest(), "round $k")
            }
            assertTrue(most <= 2 * stored, "$most packets stored, ${s.pathChallengesSentForTest} challenges sent")
        }
    }

    /** Responses that waited at the bound all leave once the client acknowledges again (section 8.2.2: "MUST respond"). */
    @Test fun negative_responsesHeldAtTheBoundLeaveOnceAcknowledged() {
        val (p, c, s) = connected()
        p.use { _ ->
            val before = s.pathResponsesSentForTest
            p.withoutClientAcks(s)
            p.challenge(c, s, 100)
            assertTrue(s.paths.responses > 0, "some wait")
            p.filterToServer = { _, _ -> true }
            repeat(100) { p.step() }
            assertEquals(0, s.paths.responses, "none waits")
            assertEquals(before + 100, s.pathResponsesSentForTest, "each answered once")
            assertEquals(0, s.loss.pathFramePackets(s.cc), "none counted")
            assertNull(p.closed(s))
            // and the connection goes on: a challenge is answered at once
            c.testInjectPathChallenges = 1
            p.step()
            assertEquals(before + 101, s.pathResponsesSentForTest)
        }
    }

    /** Below the bound a full window holds nothing: the response leaves in the round its challenge came. */
    @Test fun aResponseBelowTheBoundLeavesWithTheWindowFull() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.withoutClientAcks(s)
            val before = s.pathResponsesSentForTest
            for (k in 1..32) {
                c.testInjectPathChallenges = 1
                p.step()
                assertEquals(before + k, s.pathResponsesSentForTest, "round $k")
            }
            assertTrue(s.cc.cwnd - s.cc.bytesInFlight < MIN_WINDOW_DATAGRAM, "the window is full")
        }
    }

    /** A window the test sets, with no growth, no pacing and no reaction to loss. */

    /** A window that moves only when the test sets it. */
    internal class FixedWindow : CongestionController {
        override var cwnd: Long = 12_000L
        override var bytesInFlight: Long = 0L
        override val sendQuantum: Int get() = 12_000

        override fun onPacketSent(
            now: TimeMark,
            bytes: Int,
        ) {
            bytesInFlight += bytes
        }

        override fun onAck(
            now: TimeMark,
            sentTime: TimeMark,
            bytes: Int,
            smoothedRtt: Duration,
            appLimited: Boolean,
        ) {
            bytesInFlight -= bytes
        }

        override fun onLoss(
            now: TimeMark,
            lostBytes: Int,
            largestLostSentTime: TimeMark,
            persistentCongestion: Boolean,
        ) {
            bytesInFlight -= lostBytes
        }

        override fun onEcnCe(
            now: TimeMark,
            sentTime: TimeMark,
        ) = Unit

        override fun onMtuUpdate(maxDatagramSize: Int) = Unit

        override fun onDiscarded(bytes: Int) {
            bytesInFlight -= bytes
        }

        override fun pacingRate(smoothedRtt: Duration): Long = 100_000_000L
    }
}
