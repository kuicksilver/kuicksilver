// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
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

/**
 * PATH_CHALLENGE and PATH_RESPONSE leave with the congestion window full, up to a bound of unacknowledged packets per controller
 * (`QuicLimits.pathFramePackets`); past it they wait for the window as everything else does (RFC 9000 section 8.2.2: "MUST NOT delay
 * transmission of a packet containing a PATH_RESPONSE frame unless constrained by congestion control").
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class PathFrameBoundTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What one controller may have unacknowledged here: the bound, and a window of 12000 bytes in full datagrams. */
    private val perController = 32 + 10

    /** The same with one controller in use, and the probes of the PTOs that back off meanwhile. */
    private val stored = perController + 24

    private fun connected(serverQuic: QuicConfig = QuicConfig.Default): Triple<EndpointPair, ConnectionCore, ConnectionCore> {
        val p = EndpointPair(serverQuic = serverQuic)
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

    /** Challenges answered but never acknowledged: the packets kept are bounded, and the responses that wait then end the connection. */
    @Test fun negative_unacknowledgedPathResponsesStayBounded() {
        val (p, c, s) = connected()
        p.use { _ ->
            p.withoutClientAcks(s)
            val most = p.challenge(c, s, 3000)
            assertTrue(most <= stored, "$most packets stored, ${s.pathResponsesSentForTest} responses sent")
            assertEquals(TransportError.PROTOCOL_VIOLATION, assertIs<QuicException.ConnectionLost.TransportClosed>(p.closed(s)).code)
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

    /** Challenges from an address the connection does not use, and ones that reached another address of ours, count the same way. */
    @Test fun negative_unacknowledgedPathResponsesOnOtherPathsStayBounded() {
        for (stray in listOf(false, true)) {
            val (p, c, s) = connected()
            p.use { _ ->
                p.withoutClientAcks(s)
                p.clientListensOnSource = false
                if (stray) p.serverLocal = InetSocketAddress("192.0.2.10", 443)
                repeat(3) { p.step() }
                val most =
                    p.challenge(c, s, 3000) {
                        if (stray) {
                            p.serverLocal = InetSocketAddress("192.0.2.11", 443)
                        } else {
                            p.clientSource = InetSocketAddress("10.0.0.7", 40007)
                        }
                    }
                // the other path has a window and a count of its own
                assertTrue(most <= 2 * stored, "stray=$stray: $most packets stored, ${s.pathResponsesSentForTest} responses sent")
            }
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
}
