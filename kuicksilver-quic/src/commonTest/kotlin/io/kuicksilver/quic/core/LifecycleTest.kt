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
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeoutKind
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.wire.FrameEncoder
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.WireWriter
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class LifecycleTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun silence(
        p: CorePair,
        d: kotlin.time.Duration,
        tick: kotlin.time.Duration = 50.milliseconds,
    ) {
        val end =
            p.now + d
        while (p.now < end) {
            p.advance(tick)
            p.step()
        }
    }

    @Test fun idleTimeoutIsMinOfPeers() {
        val p = CorePair(serverQuic = quicConfig { maxIdleTimeout = 10.seconds })
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 11.seconds)
            val c = p.closedReason(p.clientEvents)
            assertIs<QuicException.ConnectionLost.Timeout>(c)
            assertEquals(TimeoutKind.Idle, c.kind)
            assertEquals(10.seconds, c.duration)
            val s = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.Timeout>(s)
            assertEquals(10.seconds, s.duration)
            assertEquals(ConnectionState.Closed, p.client.state)
        }
    }

    @Test fun idleTimeoutAtLeastThreePto() {
        // peer idle 100 ms, but RTT samples of ~300 ms make the PTO ≈ 1 s: the effective idle timeout is 3 x PTO (RFC 9000 section 10.1)
        val p = CorePair(serverQuic = quicConfig { maxIdleTimeout = 100.milliseconds })
        p.use { _ ->
            assertTrue(
                p.runUntil(tick = 300.milliseconds) {
                    p.clientEvents.any { it is io.kuicksilver.quic.ConnectionEvent.HandshakeCompleted } &&
                        p.serverEvents.any { it is io.kuicksilver.quic.ConnectionEvent.HandshakeCompleted }
                },
                "handshake: client=${p.closedReason(p.clientEvents)} server=${p.closedReason(p.serverEvents)}",
            )
            p.runUntil(limit = 1.seconds, tick = 300.milliseconds) { false }
            val pto = p.client.stats.smoothedRtt + p.client.stats.rttVar * 4 + 25.milliseconds
            assertTrue(pto >= 500.milliseconds, "PTO $pto")
            p.advance(2.seconds)
            p.step()
            assertNull(p.closedReason(p.clientEvents), "alive after 2 s of silence (3 x PTO = ${pto * 3})")
            silence(p, pto * 3 + 100.milliseconds)
            assertIs<QuicException.ConnectionLost.Timeout>(p.closedReason(p.clientEvents))
        }
    }

    @Test fun idleRestartsOnReceive() {
        val p =
            CorePair(
                serverQuic = quicConfig { maxIdleTimeout = 2.seconds },
                clientQuic =
                    quicConfig {
                        maxIdleTimeout = 2.seconds
                        keepAlive =
                            1.seconds
                    },
            )
        ; p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 6.seconds)
            assertNull(p.closedReason(p.serverEvents), "client keep-alive traffic restarts the server's idle timer")
        }
    }

    /**
     * RFC 9000 section 10.1: past the idle deadline the connection is idle whatever the application does next. A write that
     * reaches the core before its `onTimeout` (an endpoint whose timer was overdue, a sans-IO driver that polls first) sends
     * nothing: an ack-eliciting packet would restart the timer ("when sending an ack-eliciting packet if no other ack-eliciting
     * packets have been sent since last receiving and processing a packet") and keep a connection that already timed out.
     */
    @Test fun negative_nothingIsSentPastTheIdleDeadline() {
        val p =
            CorePair(
                serverQuic = quicConfig { maxIdleTimeout = 2.seconds },
                clientQuic = quicConfig { maxIdleTimeout = 2.seconds },
            )
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 500.milliseconds)
            assertNull(p.closedReason(p.clientEvents))
            p.advance(3.seconds) // past the deadline; no timer has run yet
            val id = p.client.openStream(bidi = true)
            assertEquals(1, p.client.writeStream(id, byteArrayOf(1), 0, 1, false))
            val out = io.kuicksilver.quic.PacketBatch(8)
            try {
                assertEquals(0, p.client.poll(out, p.now), "nothing goes out once the idle deadline passed")
            } finally {
                out.close()
            }
            p.client.onTimeout(p.now)
            assertEquals(ConnectionState.Closed, p.client.state, "the idle timer still closes it")
        }
    }

    @Test fun handshakeTimeout10s() {
        val p = CorePair(crypto = ksl)
        p.filterToClient = { _, _ -> false }
        p.use { _ ->
            p.runUntil(limit = 11.seconds, tick = 100.milliseconds) { p.closedReason(p.clientEvents) != null }
            val c = p.closedReason(p.clientEvents)
            assertIs<QuicException.ConnectionLost.Timeout>(c)
            assertEquals(TimeoutKind.Handshake, c.kind)
            assertEquals(10.seconds, c.duration)
            // the message tells a blocked UDP path (nothing came back) from a stalled handshake, and names the peer
            val m = c.message!!
            assertTrue(m.startsWith("Handshake timeout after 10s: "), m)
            assertTrue("no packet came back from the server" in m, m)
            assertTrue(p.client.remoteAddress.toString() in m, m)
        }
    }

    /** The server answered, then its peer's packets stopped reaching it: the message says the handshake stalled. */
    @Test fun handshakeTimeoutAfterTheServerAnsweredSaysItStalled() {
        val p = CorePair(crypto = ksl)
        p.filterToServer = { index, _ -> index == 0 }
        p.use { _ ->
            p.runUntil(limit = 11.seconds, tick = 100.milliseconds) { p.closedReason(p.clientEvents) != null }
            val c = assertIs<QuicException.ConnectionLost.Timeout>(p.closedReason(p.clientEvents))
            val m = c.message!!
            assertTrue("the server answered, then the handshake stalled" in m, m)
        }
    }

    /** Keep-alive with our idle timeout off holds a connection whose peer has one. */
    @Test fun keepAliveWithoutLocalIdleTimeoutKeepsPeerAlive() {
        val p =
            CorePair(
                serverQuic = quicConfig { maxIdleTimeout = 2.seconds },
                clientQuic =
                    quicConfig {
                        maxIdleTimeout = null
                        keepAlive = 1.seconds
                    },
            )
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 10.seconds)
            assertNull(p.closedReason(p.clientEvents))
            assertNull(p.closedReason(p.serverEvents))
        }
    }

    /**
     * A peer whose idle timeout is shorter than our keep-alive interval: PINGs go out at least every half of the effective
     * idle timeout (as quic-go's KeepAlivePeriod), so the connection lives; it timed out at the peer's 2 s before.
     */
    @Test fun keepAliveFollowsAShorterPeerIdleTimeout() {
        val p =
            CorePair(
                serverQuic = quicConfig { maxIdleTimeout = 2.seconds },
                clientQuic = quicConfig { keepAlive = 20.seconds },
            )
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 30.seconds)
            assertNull(p.closedReason(p.clientEvents))
            assertNull(p.closedReason(p.serverEvents))
        }
    }

    @Test fun keepAliveOffByDefault() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 1.seconds)
            val sent = p.client.stats.packetsSent
            silence(p, 28.seconds)
            assertEquals(sent, p.client.stats.packetsSent, "no PING without keepAlive")
        }
    }

    /**
     * `QuicConnection.ping` (RFC 9000 section 10.1.2: a PING tests the connection for liveness): on a quiet connection
     * nothing is in flight, so a path that stops carrying packets shows no probe timeout; a requested PING is ack-eliciting,
     * the peer acknowledges it on a live path, and on a dead one it leads to probe timeouts (RFC 9002 section 6.2), the signal
     * the client engine's stall detection reads.
     */
    @Test fun requestedPingIsAcknowledgedOnALivePath() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 1.seconds)
            val sent = p.client.stats.packetsSent
            assertTrue(p.client.requestPing())
            silence(p, 500.milliseconds)
            assertTrue(p.client.stats.packetsSent > sent, "the PING went out")
            assertEquals(0L, p.client.stats.bytesInFlight, "and was acknowledged")
            assertEquals(0, p.client.stats.ptoCount)
        }
    }

    @Test fun requestedPingProbesADeadPath() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 1.seconds)
            p.filterToServer = { _, _ -> false }
            p.filterToClient = { _, _ -> false }
            silence(p, 3.seconds)
            assertEquals(0, p.client.stats.ptoCount, "a quiet connection shows nothing of a dead path")
            assertTrue(p.client.requestPing())
            silence(p, 3.seconds)
            assertTrue(p.client.stats.ptoCount >= 3, "probe timeouts after the PING: ${p.client.stats.ptoCount}")
        }
    }

    /** `stats.idleTimeout`: the smaller of both sides' `max_idle_timeout` once the peer's arrived (RFC 9000 section 10.1). */
    @Test fun statsTellTheIdleTimeoutInForce() {
        val p = CorePair(serverQuic = quicConfig { maxIdleTimeout = 10.seconds })
        p.use { _ ->
            assertEquals(30.seconds, p.client.stats.idleTimeout, "ours until the server's parameters arrive")
            assertTrue(p.handshake())
            assertEquals(10.seconds, p.client.stats.idleTimeout)
        }
    }

    @Test fun negative_noPingBeforeTheHandshakeCompleted() {
        val p = CorePair()
        p.use { _ ->
            assertEquals(false, p.client.requestPing(), "before 1-RTT keys the handshake's own probes test the path")
        }
    }

    @Test fun keepAlivePingsKeepConnectionAlive() {
        val p = CorePair(clientQuic = quicConfig { keepAlive = 20.seconds })
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 120.seconds, tick = 1.seconds)
            assertNull(p.closedReason(p.clientEvents))
            assertNull(p.closedReason(p.serverEvents))
        }
    }

    @Test fun applicationCloseBeforeConfirmedCarriesCodeIn1Rtt() {
        // RFC 9000 section 10.2.3: Initial/Handshake copies become 0x1c APPLICATION_ERROR without the reason; the 1-RTT copy keeps the application's code.
        // The server here has confirmed and dropped its Handshake keys, so it reads the 1-RTT copy (pre-release review leftover: the code was lost everywhere).
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            assertTrue(p.runUntil { p.client.hasHandshakeKeys && p.server?.state == ConnectionState.Confirmed })
            // what the test is about: the client closes before it is confirmed (the server's HANDSHAKE_DONE is still on its way),
            // so it still has its Handshake keys and sends the Handshake copy beside the 1-RTT one
            assertNotEquals(ConnectionState.Confirmed, p.client.state, "the client is still unconfirmed")
            assertTrue(!p.client.spaceDiscarded[SpaceId.Handshake.ordinal], "and still has its Handshake keys")
            p.client.close(7, "bye", p.now)
            assertTrue(p.runUntil(limit = 500.milliseconds) { p.closedReason(p.serverEvents) != null }, "the server read the close")
            val s = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.ApplicationClosed>(s, "server saw: $s")
            assertEquals(7L, s.code)
            assertEquals("bye", s.reason)
            assertEquals(Initiator.Peer, s.initiator)
        }
    }

    @Test fun applicationCloseInHandshakeSpaceIsDowngraded() {
        // a peer that still only has Handshake keys sees APPLICATION_ERROR without a reason
        val p = CorePair(crypto = ksl)
        p.filterToClient = { _, _ -> false } // the client never gets the server's flight: it stays unconfirmed and keeps Handshake keys
        p.use { _ ->
            p.runUntil(limit = 2.seconds) { p.server != null && p.server!!.hasHandshakeKeys }
            p.server!!.close(9, "server bye", p.now)
            p.filterToClient = { _, _ -> true }
            p.runUntil(limit = 2.seconds) { p.closedReason(p.clientEvents) != null }
            val c = p.closedReason(p.clientEvents)
            assertIs<QuicException.ConnectionLost.TransportClosed>(c, "client saw: $c")
            assertEquals(0x0cL, c.code)
            assertEquals("", c.reason)
        }
    }

    @Test fun applicationCloseAfterConfirmed() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            p.client.close(7, "bye", p.now)
            p.runUntil(limit = 500.milliseconds) {
                p.closedReason(p.serverEvents) !=
                    null
            }
            val s = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.ApplicationClosed>(s)
            assertEquals(7L, s.code)
            assertEquals("bye", s.reason)
            assertEquals(Initiator.Peer, s.initiator)
            val c = p.closedReason(p.clientEvents)
            assertIs<QuicException.ConnectionLost.ApplicationClosed>(c)
            assertEquals(Initiator.Local, c.initiator)
        }
    }

    @Test fun closingStateLastsThreePto() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            p.filterToServer = {
                _,
                _,
                ->
                false
            }
            p.client.close(1, "", p.now)
            assertEquals(ConnectionState.Closing, p.client.state)
            val pto =
                p.client.stats.smoothedRtt + p.client.stats.rttVar * 4 + 25.milliseconds
            silence(p, pto * 2, tick = 10.milliseconds)
            assertEquals(ConnectionState.Closing, p.client.state)
            silence(p, pto * 2, tick = 10.milliseconds)
            assertEquals(ConnectionState.Closed, p.client.state)
        }
    }

    @Test fun drainingSendsNothing() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.client.close(1, "", p.now)
            p.runUntil(limit = 200.milliseconds) {
                p.closedReason(p.serverEvents) !=
                    null
            }
            assertEquals(ConnectionState.Draining, p.server!!.state)
            val sent = p.sentToClient
            silence(p, 2.seconds)
            assertEquals(sent, p.sentToClient)
        }
    }

    /**
     * RFC 9000 section 10.2.2: an endpoint that received the peer's CONNECTION_CLOSE is draining and acts on nothing
     * more. The frames behind the CONNECTION_CLOSE in the same packet are not applied: no stream is opened, nothing is
     * readable, and no event follows the Closed one. They used to go through the dispatcher as on an open connection.
     */
    @Test fun negative_framesBehindTheClosingFrameAreNotApplied() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.client.state == ConnectionState.Confirmed && p.server!!.state == ConnectionState.Confirmed })
            val b = PacketBuffer.allocate(128)
            val frames =
                try {
                    val w = WireWriter(b, 0, 128)
                    FrameEncoder.connectionClose(w, application = true, code = 7, frameType = 0, reason = ByteArray(0))
                    // a STREAM frame (with length and FIN) on a new unidirectional stream of the client's, and a PING
                    w.u8(0x0b)
                    w.varint(2)
                    w.varint(3)
                    w.bytes(byteArrayOf(1, 2, 3), 0, 3)
                    w.u8(0x01)
                    b.toByteArray(w.pos)
                } finally {
                    b.close()
                }
            p.client.testInjectFrames += 3 to frames
            val before = p.serverEvents.size
            assertTrue(p.runUntil(limit = 200.milliseconds) { p.closedReason(p.serverEvents) != null })
            val s = p.server!!
            assertEquals(ConnectionState.Draining, s.state)
            val after = p.serverEvents.drop(before)
            assertTrue(after.last() is ConnectionEvent.Closed, "nothing follows the Closed event: $after")
            assertTrue(
                after.none { it is ConnectionEvent.StreamOpened || it is ConnectionEvent.StreamReadable },
                "no stream of the packet: $after",
            )
            assertEquals(0, s.takeStreamBytes(2, ByteArray(8), 0, 8), "and nothing to read")
            val sent = p.sentToClient
            silence(p, 2.seconds)
            assertEquals(sent, p.sentToClient, "a draining connection sends nothing")
            assertTrue(p.serverEvents.last() is ConnectionEvent.Closed)
        }
    }

    /**
     * What a packet brought before the frame that ends the connection is reported before the end, whatever ends it: a loop
     * stops reading events at the Closed one. [events] are those of [c] since the peer's stream [id] came, and its bytes are
     * read after them.
     */
    private fun assertTheStreamCameBeforeTheEnd(
        c: ConnectionCore,
        id: Long,
        events: List<ConnectionEvent>,
    ) {
        val told = events.map { it::class }
        val both = listOf(ConnectionEvent.StreamOpened::class, ConnectionEvent.StreamReadable::class, ConnectionEvent.Closed::class)
        assertEquals(both, told.filter { it in both })
        assertEquals(ConnectionEvent.Closed::class, told.last())
        val got = ByteArray(8)
        assertEquals(3, c.takeStreamBytes(id, got, 0, 8), "what the stream brought is read after the end")
        assertContentEquals(byteArrayOf(1, 2, 3), got.copyOf(3))
    }

    private fun confirmed(block: (CorePair) -> Unit) {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.client.state == ConnectionState.Confirmed && p.server!!.state == ConnectionState.Confirmed })
            block(p)
        }
    }

    /** One packet of the client's: a STREAM frame that opens its stream 2, with three bytes and the FIN, then [end]. */
    private fun streamAndEndInOnePacket(end: (WireWriter) -> Unit) =
        confirmed { p ->
            val b = PacketBuffer.allocate(128)
            try {
                val w = WireWriter(b, 0, 128)
                w.u8(0x0b)
                w.varint(2)
                w.varint(3)
                w.bytes(byteArrayOf(1, 2, 3), 0, 3)
                end(w)
                p.client.testInjectFrames += 3 to b.toByteArray(w.pos)
            } finally {
                b.close()
            }
            val before = p.serverEvents.size
            assertTrue(p.runUntil(limit = 200.milliseconds) { p.closedReason(p.serverEvents) != null })
            assertTheStreamCameBeforeTheEnd(p.server!!, 2, p.serverEvents.drop(before))
        }

    @Test fun negative_aStreamInThePacketOfTheCloseIsReportedBeforeIt() =
        streamAndEndInOnePacket {
            FrameEncoder.connectionClose(it, application = true, code = 7, frameType = 0, reason = ByteArray(0))
        }

    /** HANDSHAKE_DONE from a client is a PROTOCOL_VIOLATION: this side closes. */
    @Test fun negative_aStreamInThePacketOfAnErrorIsReportedBeforeTheEnd() = streamAndEndInOnePacket { it.u8(0x1e) }

    /** The server's stream 3 came, and [end] ends the client's connection before its events were collected. */
    private fun streamThenEnd(end: (ConnectionCore, CorePair) -> Unit) =
        confirmed { p ->
            val before = p.clientEvents.size
            val b = PacketBuffer.of(byteArrayOf(1, 2, 3))
            try {
                p.client.streams.onStream(3, 0, b, 0, 3, true)
            } finally {
                b.close()
            }
            end(p.client, p)
            p.drainEvents(p.client, p.clientEvents)
            assertTheStreamCameBeforeTheEnd(p.client, 3, p.clientEvents.drop(before))
        }

    @Test fun negative_aStreamNotCollectedYetIsReportedBeforeASilentEnd() =
        streamThenEnd { c, _ -> c.silentClose(QuicException.ConnectionLost.NoViablePath()) }

    /** A Stateless Reset with the server's token reaches the client's connection [c]. */
    private fun statelessReset(
        c: ConnectionCore,
        p: CorePair,
    ) {
        val token = assertNotNull(c.peerResetTokenForTest(0), "the server's reset token")
        val reset = ByteArray(40) { 0x41 }
        token.copyInto(reset, reset.size - token.size)
        val b = PacketBuffer.of(reset)
        try {
            assertTrue(c.checkStatelessReset(b, reset.size, c.remoteAddress, p.now), "a Stateless Reset with the server's token")
        } finally {
            b.close()
        }
    }

    /** The client closed with code 7, then [again] ends it a second way: the first end is the one that is told, once. */
    private fun assertTheFirstEndStands(again: (ConnectionCore, CorePair) -> Unit) =
        confirmed { p ->
            val c = p.client
            val before = p.clientEvents.size
            c.close(7, "bye", p.now)
            p.drainEvents(c, p.clientEvents)
            again(c, p)
            p.drainEvents(c, p.clientEvents)
            val told = p.clientEvents.drop(before)
            val ends = told.filterIsInstance<ConnectionEvent.Closed>().map { it.reason }
            assertEquals(1, ends.size, "Closed is raised once: $ends")
            assertEquals(7L, assertIs<QuicException.ConnectionLost.ApplicationClosed>(ends.single()).code)
            assertEquals(ends.single(), c.closedReason)
        }

    /** RFC 9000 section 10.3.1: the reset still ends the closing state at once, and nothing more is sent. */
    @Test fun negative_aStatelessResetWhileClosingTellsNoSecondEnd() =
        assertTheFirstEndStands { c, p ->
            val end = c.timers.closeDeadline
            statelessReset(c, p)
            assertEquals(ConnectionState.Draining, c.state)
            assertEquals(end, c.timers.closeDeadline)
            assertEquals(0, c.poll(p.batch, p.now), "the CONNECTION_CLOSE that waited is not sent any more")
        }

    @Test fun negative_aFailureWhileClosingTellsNoSecondEnd() =
        assertTheFirstEndStands { c, p ->
            c.failInternal(IllegalStateException("late"), p.now)
            assertEquals(ConnectionState.Closed, c.state)
        }

    @Test fun negative_aStreamNotCollectedYetIsReportedBeforeAStatelessReset() =
        streamThenEnd { c, p ->
            statelessReset(c, p)
        }

    /**
     * The same for the packets coalesced behind the one that carried the CONNECTION_CLOSE (a server's Handshake packet
     * with the close, then a 1-RTT packet with stream data, in one datagram): they are not processed.
     */
    @Test fun negative_packetsBehindTheClosingPacketAreNotProcessed() {
        val p = CorePair()
        p.use { _ ->
            // the client's second flight never arrives: the server keeps its Handshake keys and has 1-RTT keys to write with
            p.step()
            p.step()
            val s = assertNotNull(p.server)
            p.filterToServer = { _, _ -> false }
            assertTrue(p.runUntil { p.clientEvents.any { it is ConnectionEvent.HandshakeCompleted } }, "the client completed")
            p.filterToClient = { _, _ -> false }
            val batch = PacketBatch(16)
            try {
                fun packets(dgram: ByteArray): List<Pair<PacketType?, ByteArray>> {
                    val out = ArrayList<Pair<PacketType?, ByteArray>>()
                    val buf = PacketBuffer.of(dgram)
                    try {
                        val v = PacketHeaderView()
                        var off = 0
                        while (off < dgram.size && PacketHeaderCodec.parse(buf, off, dgram.size, 8, v)) {
                            val end = if (v.type == PacketType.OneRtt) dgram.size else v.packetEnd
                            out += v.type to dgram.copyOfRange(off, end)
                            if (end <= off) break
                            off = end
                        }
                    } finally {
                        buf.close()
                    }
                    return out
                }

                fun poll(): List<Pair<PacketType?, ByteArray>> {
                    batch.clear()
                    val n = s.poll(batch, p.now)
                    return (0 until n).flatMap { packets(batch.buffer(it).toByteArray(batch.length(it))) }
                }
                poll() // whatever the server still had to send
                val id = s.openStream(false)
                s.writeStream(id, byteArrayOf(1, 2, 3), 0, 3, true)
                val data = poll().firstOrNull { it.first == PacketType.OneRtt }?.second
                assertNotNull(data, "a 1-RTT packet with the stream data")
                s.close(7, "", p.now)
                val close = poll().firstOrNull { it.first == PacketType.Handshake }?.second
                assertNotNull(close, "the CONNECTION_CLOSE in a Handshake packet")
                val before = p.clientEvents.size
                val dgram = close + data
                val buf = PacketBuffer.of(dgram)
                try {
                    p.client.handleDatagram(buf, dgram.size, CoreFixtures.serverAddr, Ecn.NotEct, p.now)
                } finally {
                    buf.close()
                }
                p.drainEvents(p.client, p.clientEvents)
                assertEquals(ConnectionState.Draining, p.client.state)
                val after = p.clientEvents.drop(before)
                assertTrue(after.last() is ConnectionEvent.Closed, "nothing follows the Closed event: $after")
                assertTrue(after.none { it is ConnectionEvent.StreamOpened || it is ConnectionEvent.StreamReadable }, "$after")
            } finally {
                batch.close()
            }
        }
    }

    /**
     * The closing period's deadline ends the connection and records how late its timer ran (the leak sentinel allows a
     * held-up loop that lateness), and the PTO the period was set from: 3 x it.
     */
    @Test fun closingPeriodRecordsItsPtoAndHowLateItsTimerRan() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            val start = p.now
            p.client.close(1, "", p.now)
            val pto = assertNotNull(p.client.timers.closePto)
            val end = assertNotNull(p.client.timers.closeDeadline)
            assertEquals(start + pto * 3, end, "3 x the PTO it reports")
            assertNull(p.client.timers.closedLateBy)
            p.filterToClient = { _, _ -> false } // no CONNECTION_CLOSE back: the deadline ends it
            p.advance(end - p.now + 700.milliseconds) // a loop held up 700 ms past the deadline
            p.client.onTimeout(p.now)
            assertEquals(ConnectionState.Closed, p.client.state)
            assertEquals(700.milliseconds, p.client.timers.closedLateBy)
        }
    }

    /**
     * The closing period after PTOs fired is 3 x the PTO without its backoff (RFC 9002 section 6.2.1's computation, the
     * value the core reports with the period): two unanswered probes make the backed-off PTO 4 times it.
     */
    @Test fun closingAfterPtosUsesThePtoWithoutItsBackoff() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            p.filterToServer = { _, _ -> false } // nothing is acknowledged: the PTO fires and backs off
            val id = p.client.openStream(true)
            p.client.writeStream(id, ByteArray(2000), 0, 2000, false)
            assertTrue(p.runUntil(10.seconds) { p.client.loss.ptoCount >= 2 }, "two PTOs fired")
            val base = p.client.pto()
            p.client.close(1, "", p.now)
            assertEquals(base, p.client.timers.closePto, "the PTO without the backoff multiplier")
            assertEquals(p.now + base * 3, p.client.timers.closeDeadline)
        }
    }

    /**
     * RFC 9000 section 10.2.2: a closing endpoint MAY enter the draining state on the peer's CONNECTION_CLOSE, and "In this case,
     * the draining state ends when the closing state would have ended". Both sides close at once, so each gets the other's
     * close while closing: the period keeps the end the close set (before, draining set a new 3 x PTO from the receipt).
     */
    @Test fun drainingAfterClosingKeepsTheClosingEndTime() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            val server = p.server!!
            p.client.close(1, "", p.now)
            server.close(2, "", p.now)
            val clientEnd = p.client.timers.closeDeadline
            val serverEnd = server.timers.closeDeadline
            assertNotNull(clientEnd)
            assertNotNull(serverEnd)
            p.runUntil(limit = 500.milliseconds) {
                p.client.state == ConnectionState.Draining && server.state == ConnectionState.Draining
            }
            assertEquals(clientEnd, p.client.timers.closeDeadline, "the client's period ends when its closing state would have")
            assertEquals(serverEnd, server.timers.closeDeadline, "the server's period ends when its closing state would have")
        }
    }

    /**
     * RFC 9000 section 10.2.2, "Retaining packet protection keys is unnecessary once a connection is in the draining state":
     * a draining connection frees its keys and TLS session at its next poll, long before its period ends; the closing peer
     * keeps them (it repeats its CONNECTION_CLOSE, section 10.2.1) until it is closed.
     */
    @Test fun drainingFreesItsKeysAndClosingKeepsThem() {
        val p = CorePair(crypto = StrictSessions(io.kuicksilver.tls.KslQuicCrypto)) // real TLS; a freed session answers nothing
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            val server = p.server!!

            // what each session said: the getters keep answering it once the session is gone
            fun facts(c: io.kuicksilver.quic.ConnectionCore) =
                listOf(
                    c.peerCertificates,
                    c.localCertificates,
                    c.negotiatedAlpn,
                    c.keyExchangeGroup,
                    c.peerCertificateCompression,
                    c.earlyDataAccepted,
                )
            val serverFacts = facts(server)
            // the client's are not read before its close: the peer chain is fetched from the session on first use
            p.client.close(1, "", p.now)
            p.runUntil(limit = 200.milliseconds) { server.state == ConnectionState.Draining }
            silence(p, 10.milliseconds) // the loop polls every connection after its input
            assertEquals(serverFacts, facts(server), "a draining connection's getters answer as before")
            assertEquals(ConnectionState.Draining, server.state)
            assertTrue(server.cryptoReleasedForTest, "a draining connection holds no keys and no TLS session")
            assertEquals(false, server.releasedForTest, "its period, and its qlog trace, go on until it is closed")
            assertEquals(ConnectionState.Closing, p.client.state)
            assertEquals(false, p.client.cryptoReleasedForTest, "a closing connection keeps its keys to repeat its CONNECTION_CLOSE")
            silence(p, 3.seconds)
            assertEquals(ConnectionState.Closed, server.state)
            assertEquals(ConnectionState.Closed, p.client.state)
            assertTrue(server.releasedForTest)
            assertTrue(p.client.cryptoReleasedForTest && p.client.releasedForTest)
            assertEquals(serverFacts, facts(server), "and once closed")
            assertTrue(p.client.peerCertificates.isNotEmpty(), "a closed connection still names the chain its peer presented")
            assertEquals(serverFacts[2], p.client.negotiatedAlpn, "and the ALPN both agreed")
            assertTrue(p.client.keyExchangeGroup != null)
        }
    }

    @Test fun reasonTruncatedTo1KiBLossyUtf8() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            val raw = ByteArray(2000) { 0xff.toByte() }
            p.client.close(1, raw.decodeToString(), p.now)
            p.runUntil(limit = 500.milliseconds) { p.closedReason(p.serverEvents) != null }
            val s = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.ApplicationClosed>(s)
            assertTrue(s.reason.encodeToByteArray().size <= 1024, "${s.reason.encodeToByteArray().size}")
            p.client.testInjectCloseReasonBytes = raw // a transport close with raw invalid bytes
        }
        val q = CorePair()
        q.use { _ ->
            assertTrue(q.handshake())
            q.client.testInjectCloseReasonBytes = ByteArray(2000) { 0xff.toByte() }
            q.runUntil(limit = 500.milliseconds) {
                q.closedReason(q.serverEvents) !=
                    null
            }
            val s = q.closedReason(q.serverEvents)
            assertIs<QuicException.ConnectionLost.TransportClosed>(s)
            assertTrue(s.reason.encodeToByteArray().size <= 1024)
            assertEquals(1024, s.reasonBytes.size)
            assertTrue(
                s.reasonBytes.all {
                    it ==
                        0xff.toByte()
                },
            )
        }
    }

    /** The frames of the 1-RTT packet in a Null-protected datagram (short header behind any long ones), or null without one. */
    private fun nullOneRttPayload(
        d: ByteArray,
        dcidLen: Int,
    ): ByteArray? {
        val hv = PacketHeaderView()
        val b = PacketBuffer.of(d)
        try {
            var off = 0
            while (off < d.size && PacketHeaderCodec.parse(b, off, d.size, dcidLen, hv)) {
                if (d[off].toInt() and 0x80 == 0) {
                    val pnLen = (d[off].toInt() and 0x03) + 1
                    return d.copyOfRange(hv.pnOffset + pnLen, hv.packetEnd - 16)
                }
                if (hv.packetEnd <= off) break
                off = hv.packetEnd
            }
            return null
        } finally {
            b.close()
        }
    }

    /** A QUIC variable-length integer at [off]: its value and its size. */
    private fun varint(
        b: ByteArray,
        off: Int,
    ): Pair<Long, Int> {
        val len = 1 shl ((b[off].toInt() and 0xc0) ushr 6)
        var v = (b[off].toLong() and 0x3f)
        for (i in 1 until len) v = (v shl 8) or (b[off + i].toLong() and 0xff)
        return v to len
    }

    /**
     * RFC 9000 section 10.2.3 / 10.2.1: the CONNECTION_CLOSE is what a closing endpoint sends. A server below its
     * anti-amplification budget with 1-RTT keys closed with a 1024-byte reason: the 0x1d frame did not fit the 1-RTT packet and
     * was skipped, while the packet (padding only) still counted as the close. The reason is now cut to fit.
     */
    @Test fun closeReasonIsTruncatedToFitTheBudget() {
        val p = CorePair()
        p.filterToServer = { i, _ -> i == 0 } // only the ClientHello: the client's address stays unvalidated
        p.use { _ ->
            p.step()
            p.step()
            val s = p.server!!
            assertTrue(s.writeKeys[3] != null && !s.addressValidated, "the server holds 1-RTT keys, unvalidated")
            // as if probes had spent all but 300 bytes of the 3x budget (RFC 9000 section 8.1)
            val a = s.amplification
            a.restore(a.received, 3 * a.received - 300, validated = false)
            s.close(7, "x".repeat(1024), p.now)
            p.batch.clear()
            val n = s.poll(p.batch, p.now)
            assertEquals(1, n, "one datagram within the budget")
            val d = p.batch.buffer(0).toByteArray(p.batch.length(0))
            assertTrue(d.size <= 300, "${d.size} bytes")
            val f = nullOneRttPayload(d, p.client.localCid.length)
            assertTrue(f != null, "a 1-RTT packet in the ${d.size}-byte datagram")
            assertEquals(0x1d, f[0].toInt(), "the 1-RTT packet carries CONNECTION_CLOSE (application)")
            val (code, cl) = varint(f, 1)
            assertEquals(7L, code)
            val (len, ll) = varint(f, 1 + cl)
            assertTrue(len in 1..1023, "reason cut to $len bytes")
            val reason = f.copyOfRange(1 + cl + ll, 1 + cl + ll + len.toInt())
            assertTrue(reason.all { it == 'x'.code.toByte() })
            assertTrue(s.closeSent, "the close counts as sent")
        }
    }

    /**
     * RFC 9000 section 12.3: "A QUIC endpoint MUST NOT reuse a packet number within the same packet number space in one
     * connection"; gaps are allowed, but a packet that is not built must not cost one. A closing server below its
     * anti-amplification budget whose packet has no room for the bare CONNECTION_CLOSE (20-byte connection IDs, a two-byte
     * error code) built nothing and still took a packet number on every poll (review 2026-10-28, QC-4). The close is still
     * owed, and goes out once the budget allows it, with the next unused number.
     */
    @Test fun aPacketWithoutRoomForTheCloseTakesNoPacketNumber() {
        val long = quicConfig { connectionIdLength = 20 }
        val p = CorePair(clientQuic = long, serverQuic = long)
        p.filterToServer = { i, _ -> i == 0 }
        p.use { _ ->
            p.step()
            p.step()
            val s = p.server!!
            assertTrue(!s.addressValidated)
            s.fail(0x128, 0, "", null) // CRYPTO_ERROR: a two-byte code
            val a = s.amplification
            val spaces = SpaceId.entries.map { s.loss.space(it) }
            val hv = PacketHeaderView()
            // every budget from below the builder's own minimum to well above the bare frame in each space's header
            for (budget in 40L..160L) {
                val before = spaces.map { it.nextPn }
                a.restore(a.received, 3 * a.received - budget, validated = false)
                p.batch.clear()
                val n = s.poll(p.batch, p.now)
                val built = IntArray(spaces.size)
                for (i in 0 until n) {
                    var off = 0
                    val len = p.batch.length(i)
                    while (off < len && PacketHeaderCodec.parse(p.batch.buffer(i), off, len, p.client.localCid.length, hv)) {
                        val space =
                            when (hv.type) {
                                PacketType.Initial -> SpaceId.Initial
                                PacketType.Handshake -> SpaceId.Handshake
                                else -> SpaceId.Application
                            }
                        built[space.ordinal]++
                        if (hv.packetEnd <= off) break
                        off = hv.packetEnd
                    }
                }
                for (sp in SpaceId.entries) {
                    assertEquals(
                        built[sp.ordinal].toLong(),
                        spaces[sp.ordinal].nextPn - before[sp.ordinal],
                        "budget $budget, $sp: packet numbers taken against packets built",
                    )
                }
            }
            assertTrue(s.closeSent, "the close went out once the budget allowed it")
        }
    }

    /** The reason bytes of the CONNECTION_CLOSE (0x1d) leading the 1-RTT packet of [d]. */
    private fun appCloseReason(
        d: ByteArray,
        dcidLen: Int,
    ): ByteArray {
        val f = nullOneRttPayload(d, dcidLen)
        assertTrue(f != null && f[0].toInt() == 0x1d, "a 1-RTT CONNECTION_CLOSE in the ${d.size}-byte datagram")
        val (_, cl) = varint(f, 1)
        val (len, ll) = varint(f, 1 + cl)
        return f.copyOfRange(1 + cl + ll, 1 + cl + ll + len.toInt())
    }

    /**
     * RFC 9000 section 19.19: the Reason Phrase "SHOULD be a UTF-8 encoded string". The 1024-byte cap and the cut to fit a packet
     * split the encoded bytes anywhere, so a reason ending in a multi-byte character went out with half of it.
     */
    @Test fun sentReasonTruncatedOnACodePointBoundary() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            p.client.close(1, "a".repeat(1023) + "\u00e9", p.now) // 1025 bytes
            p.batch.clear()
            check(p.client.poll(p.batch, p.now) >= 1)
            val r = appCloseReason(p.batch.buffer(0).toByteArray(p.batch.length(0)), p.server!!.localCid.length)
            assertEquals(1023, r.size, "cut before the 2-byte character")
            assertEquals("a".repeat(1023), r.decodeToString())
        }
        // the cut to fit an anti-amplification budget (closeReasonIsTruncatedToFitTheBudget) keeps whole characters too
        for (budget in 299L..301L) {
            val q = CorePair()
            q.filterToServer = { i, _ -> i == 0 }
            q.use { _ ->
                q.step()
                q.step()
                val s = q.server!!
                val a = s.amplification
                a.restore(a.received, 3 * a.received - budget, validated = false)
                s.close(7, "\u00e9".repeat(512), q.now)
                q.batch.clear()
                check(s.poll(q.batch, q.now) == 1)
                val r = appCloseReason(q.batch.buffer(0).toByteArray(q.batch.length(0)), q.client.localCid.length)
                assertTrue(r.isNotEmpty() && r.size < 1024, "budget $budget: ${r.size} bytes")
                assertEquals(0, r.size % 2, "budget $budget: ${r.size} bytes split a character")
                assertEquals("\u00e9".repeat(r.size / 2), r.decodeToString())
            }
        }
    }

    /**
     * RFC 9000 section 12.3: "If the packet number for sending reaches 2^62-1, the sender MUST close the connection without
     * sending a CONNECTION_CLOSE frame or any further packets." Unreachable in practice (146 000 years at 1 Mpps), so the
     * test starts the client's 1-RTT space just below the limit. Null protection: a packet's last 8 bytes are its number.
     */
    @Test fun packetNumberExhaustionClosesSilently() {
        val limit = (1L shl 62) - 1
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed }
            p.client.loss
                .space(io.kuicksilver.quic.recovery.SpaceId.Application)
                .nextPn = limit - 4
            val id = p.client.openStream(true)
            val numbers = ArrayList<Long>()
            for (round in 0 until 8) {
                if (p.client.state != ConnectionState.Closed) p.client.writeStream(id, ByteArray(100), 0, 100, false)
                p.batch.clear()
                val n = p.client.poll(p.batch, p.now)
                for (i in 0 until n) {
                    val d = p.batch.buffer(i).toByteArray(p.batch.length(i))
                    var pn = 0L
                    for (k in d.size - 8 until d.size) pn = (pn shl 8) or (d[k].toLong() and 0xff)
                    numbers += pn
                }
            }
            assertTrue(numbers.isNotEmpty() && numbers.all { it < limit }, "packet numbers sent: $numbers")
            assertEquals(ConnectionState.Closed, p.client.state, "closed at the limit")
            val r = p.closedReason(generateSequence { p.client.nextEvent() }.toList())
            assertIs<QuicException.ConnectionLost.Internal>(r, "closed silently: $r")
        }
    }

    /**
     * RFC 9000 section 10.2.1: "An endpoint in the closing state sends a packet containing a CONNECTION_CLOSE frame in response to
     * any incoming packet that it attributes to the connection" and "SHOULD limit the rate at which it generates packets in the
     * closing state"; "An endpoint MUST NOT send further packets" other than that. Ours answer at most once per PTO, and carry
     * the CONNECTION_CLOSE and padding only.
     */
    @Test fun closingStateSendsOnlyRateLimitedConnectionClose() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed && p.server?.state == ConnectionState.Confirmed }
            val s = p.server!!
            val c = p.client
            val sid = s.openStream(false)
            c.close(5, "bye", p.now)
            val sent = ArrayList<ByteArray>()

            fun pollClient() {
                p.batch.clear()
                val n = c.poll(p.batch, p.now)
                for (i in 0 until n) sent += p.batch.buffer(i).toByteArray(p.batch.length(i))
            }

            fun serverSends() {
                s.writeStream(sid, ByteArray(200), 0, 200, false)
                p.batch.clear()
                val n = s.poll(p.batch, p.now)
                val ds = (0 until n).map { p.batch.buffer(it).toByteArray(p.batch.length(it)) }
                for (d in ds) {
                    val b = PacketBuffer.of(d)
                    try {
                        c.handleDatagram(b, d.size, io.kuicksilver.quic.CoreFixtures.serverAddr, io.kuicksilver.quic.Ecn.NotEct, p.now)
                    } finally {
                        b.close()
                    }
                }
            }
            pollClient()
            assertEquals(1, sent.size, "the close goes out once")
            val pto = c.pto()
            // the server keeps sending within one PTO: no answer
            repeat(5) {
                p.advance(pto / 10)
                serverSends()
                pollClient()
            }
            assertEquals(1, sent.size, "no second close within a PTO")
            // a PTO later, one more answer for the next incoming packet
            p.advance(pto)
            serverSends()
            pollClient()
            serverSends()
            pollClient()
            assertEquals(2, sent.size, "one answer per PTO")
            for (d in sent) {
                val f = nullOneRttPayload(d, s.localCid.length)
                assertTrue(f != null && f[0].toInt() == 0x1d, "a 1-RTT CONNECTION_CLOSE")
                val (code, cl) = varint(f, 1)
                assertEquals(5L, code)
                val (len, ll) = varint(f, 1 + cl)
                val rest = f.copyOfRange(1 + cl + ll + len.toInt(), f.size)
                assertTrue(rest.all { it == 0.toByte() }, "nothing but PADDING after the CONNECTION_CLOSE")
            }
            assertEquals(ConnectionState.Closing, c.state)
        }
    }

    /**
     * 0.3.0 cross-review (RFC 9000 section 10.2.1): a closing endpoint "retains only enough information to generate a packet containing
     * a CONNECTION_CLOSE frame and to identify packets as belonging to the connection". Every frame used to run as before the close:
     * STREAM data was buffered and charged, NEW_CONNECTION_ID grew the peer's IDs, events followed the Closed one. Only the peer's
     * CONNECTION_CLOSE is acted on now (section 10.2.2: draining), and our own reason stays the connection's.
     */
    @Test fun negative_closingConnectionProcessesOnlyConnectionClose() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil { p.client.state == ConnectionState.Confirmed && p.server?.state == ConnectionState.Confirmed }
            val s = p.server!!
            val c = p.client
            p.runUntil(limit = 300.milliseconds) { c.peerCidCount >= 4 }

            fun serverSends() {
                p.batch.clear()
                val n = s.poll(p.batch, p.now)
                assertTrue(n > 0)
                val ds = (0 until n).map { p.batch.buffer(it).toByteArray(p.batch.length(it)) }
                for (d in ds) {
                    val b = PacketBuffer.of(d)
                    try {
                        c.handleDatagram(b, d.size, io.kuicksilver.quic.CoreFixtures.serverAddr, io.kuicksilver.quic.Ecn.NotEct, p.now)
                    } finally {
                        b.close()
                    }
                }
            }
            val sid = s.openStream(false)
            c.close(5, "bye", p.now)
            val peerIds = c.cids.peerSeqsForTest()
            val packets = c.packetsReceived
            c.events.clear()
            s.writeStream(sid, ByteArray(500), 0, 500, false)
            s.cids.issueRetiringOlder() // a NEW_CONNECTION_ID that retires every earlier ID
            s.testInjectPathChallenges = 1
            s.newToken = ByteArray(24) { 7 }
            s.sendNewToken = true
            serverSends()
            assertEquals(packets + 1, c.packetsReceived, "the packet was authenticated")
            assertEquals(1, c.receivedTokens?.size, "a client still keeps a NEW_TOKEN for its next connection")
            assertEquals(ConnectionState.Closing, c.state)
            assertEquals(0L, c.streams.connReceivedForTest, "no STREAM data taken while closing")
            assertEquals(peerIds, c.cids.peerSeqsForTest(), "no NEW_CONNECTION_ID taken while closing")
            assertTrue(c.events.isEmpty(), "no events after Closed: ${c.events}")
            assertTrue(!c.paths.hasResponseFor(c.path), "no PATH_CHALLENGE answered while closing")
            s.close(7, "peer bye", p.now)
            serverSends()
            assertEquals(ConnectionState.Draining, c.state, "the peer's CONNECTION_CLOSE still moves us to draining")
            val r = assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.closedReason)
            assertEquals(5L, r.code, "our reason stays")
            assertTrue(c.events.isEmpty(), "reported once: ${c.events}")
        }
    }

    @Test fun errorCodeAbove2Pow62Rejected() {
        val p = CorePair()
        p.use { _ ->
            assertFailsWith<IllegalArgumentException> {
                p.client.close(1L shl 62, "", p.now)
            }
            assertEquals(ConnectionState.Handshaking, p.client.state)
        }
    }

    @Test fun statsReflectRecovery() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake(), "client=${p.closedReason(p.clientEvents)} server=${p.closedReason(p.serverEvents)}")
            val s = p.client.stats
            assertEquals(1200, s.pathMtu)
            assertTrue(s.smoothedRtt >= 0.milliseconds && s.minRtt <= s.smoothedRtt, "srtt")
            assertTrue(s.cwnd >= 2400, "cwnd ${s.cwnd}")
            assertEquals(0L, s.lostPackets)
            assertEquals(0, s.ptoCount)
        }
    }

    @Test fun memoryCeilingIsSumOfCeilings() {
        val c = QuicConfig.Default
        val p = CorePair()
        p.use { _ ->
            // the reassembly buffers' allocation: the connection window held unread, as much again kept after reads (the budget),
            // the doubling slack on what is unread, and the smallest buffer of each stream the peer may open; the send rings':
            // the send buffer kept after acknowledgements, four times what is unacknowledged, and four smallest rings of each
            // bidirectional stream the peer may open
            assertEquals(
                3L * c.maxConnectionWindow + 1024L * (c.maxBidiStreams + c.maxUniStreams) +
                    5L * c.maxSendBuffer + 4096L * c.maxBidiStreams +
                    3L * c.limits.cryptoOutOfOrderPerLevel + c.limits.cryptoPostHandshake +
                    c.limits.undecryptablePackets * 1200L +
                    c.limits.qlogBytes,
                p.client.stats.memoryCeiling,
            )
        }
    }

    /** At the ceilings (2^60 streams of each kind, a 2^60 window) the sum saturates at Long.MAX_VALUE instead of wrapping negative. */
    @Test fun memoryCeilingSaturatesAtTheCeilings() {
        val p =
            CorePair(
                clientQuic =
                    quicConfig {
                        maxBidiStreams = 1L shl 60
                        expert { maxUniStreams = 1L shl 60 }
                        flowControl { maxConnectionWindow = QuicConfig.MAX_WINDOW }
                    },
            )
        p.use { _ -> assertEquals(Long.MAX_VALUE, p.client.stats.memoryCeiling) }
        assertEquals(Long.MAX_VALUE, satAdd(Long.MAX_VALUE - 1, 2))
        assertEquals(Long.MAX_VALUE, satMul(3, Long.MAX_VALUE / 2))
        assertEquals(6L, satMul(2, 3) + satAdd(0, 0))
    }

    // ---- final review fix pass ----
    @Test fun keepAliveDoesNotHideDeadPeer() {
        // RFC 9000 section 10.1: only the first ack-eliciting packet after receiving restarts the idle timer, so our own PINGs cannot keep a dead peer "alive"
        val p =
            CorePair(
                clientQuic =
                    quicConfig {
                        maxIdleTimeout = 4.seconds
                        keepAlive = 1.seconds
                    },
                serverQuic =
                    quicConfig {
                        maxIdleTimeout =
                            4.seconds
                    },
            )
        ; p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 500.milliseconds)
            p.filterToClient = { _, _ -> false } // the server vanishes
            silence(p, 12.seconds, tick = 100.milliseconds)
            val r = p.closedReason(p.clientEvents)
            assertIs<QuicException.ConnectionLost.Timeout>(r, "client closed by idle timeout despite keep-alive")
            assertEquals(TimeoutKind.Idle, r.kind)
        }
    }

    @Test fun closedConnectionReleasesTlsSessionAndKeys() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.client.close(0, "bye", p.now)
            p.runUntil(limit = 5.seconds, tick = 50.milliseconds) {
                p.client.state ==
                    ConnectionState.Closed &&
                    p.server!!.state == ConnectionState.Closed
            }
            assertTrue(
                p.client.state == ConnectionState.Closed && p.server!!.state == ConnectionState.Closed,
                "both reached Closed: ${p.client.state} / ${p.server!!.state}",
            )
            assertTrue(p.client.releasedForTest, "client released its TLS session and keys")
            assertTrue(p.server!!.releasedForTest, "server released its TLS session and keys")
        }
    }

    @Test fun idleClosedConnectionReleasesTlsSessionAndKeys() {
        val p = CorePair(clientQuic = quicConfig { maxIdleTimeout = 2.seconds }, serverQuic = quicConfig { maxIdleTimeout = 2.seconds })
        p.use { _ ->
            assertTrue(p.handshake())
            silence(p, 8.seconds)
            assertIs<QuicException.ConnectionLost.Timeout>(p.closedReason(p.clientEvents))
            assertTrue(p.client.releasedForTest)
        }
    }
}

/**
 * Real TLS whose sessions refuse every getter once closed: a core that read a freed session (instead of what it said when
 * freed) fails, whatever the session would have cached.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
private class StrictSessions(
    private val inner: io.kuicksilver.tls.QuicCrypto,
) : io.kuicksilver.tls.QuicCrypto by inner {
    private fun strict(s: io.kuicksilver.tls.QuicTlsSession): io.kuicksilver.tls.QuicTlsSession {
        var closed = false

        fun open() = check(!closed) { "the session was closed" }
        return object : io.kuicksilver.tls.QuicTlsSession by s {
            override val peerCertificates get() = open().let { s.peerCertificates }
            override val localCertificates get() = open().let { s.localCertificates }
            override val negotiatedAlpn get() = open().let { s.negotiatedAlpn }
            override val keyExchangeGroup get() = open().let { s.keyExchangeGroup }
            override val peerCertificateCompression get() = open().let { s.peerCertificateCompression }
            override val earlyDataAccepted get() = open().let { s.earlyDataAccepted }

            override fun close() {
                closed = true
                s.close()
            }
        }
    }

    override fun newSession(config: io.kuicksilver.tls.TlsConfig): io.kuicksilver.tls.QuicTlsSession = strict(inner.newSession(config))

    override fun newSession(
        config: io.kuicksilver.tls.TlsConfig,
        earlyData: Boolean,
    ): io.kuicksilver.tls.QuicTlsSession = strict(inner.newSession(config, earlyData))
}
