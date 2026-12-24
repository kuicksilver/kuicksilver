// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.stream

import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.DatagramPacketWriter
import io.kuicksilver.quic.DatagramSender
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.core.sendsSettled
import io.kuicksilver.quic.flow.RecvFlowController
import io.kuicksilver.quic.flow.SendFlowController
import io.kuicksilver.quic.flow.StreamLimits
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SentFrames
import io.kuicksilver.quic.wire.WireWriter
import io.kuicksilver.tls.TlsRole
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * [StreamManager.sendMovedAt]: when a stream's data last moved, for a bound on its sender's wait. Waiting for its turn, for
 * the shared buffer or for connection credit others use counts what the connection moves, and credit counts when it comes;
 * waiting for credit the peer does not give, or on a connection that moves nothing, does not.
 */
class SendMovedAtTest {
    private val buffer = PacketBuffer.of(ByteArray(FRAME + 64))

    private fun manager(
        maxData: Long = 1L shl 30,
        streamWindow: Long = 1L shl 30,
        sendBuffer: Long = 1L shl 20,
    ) = StreamManager(
        TlsRole.Client,
        quicConfig { flowControl { maxSendBuffer = sendBuffer } },
        RecvFlowController(786_432, 15_728_640),
        SendFlowController(maxData),
        StreamLimits(TlsRole.Client, 100, 100),
    ).also { it.applyPeerParameters(streamWindow, streamWindow, streamWindow, 100, 100) }

    private fun StreamManager.stream(): Long = open(bidi = true, StreamPriority.Default)

    private fun StreamManager.give(
        id: Long,
        bytes: Int,
    ): Int = write(id, ByteArray(bytes), 0, bytes, false)

    /** One packet with one STREAM frame, or null when nothing may go. */
    private fun StreamManager.packet(): SentFrames? {
        val frames = SentFrames()
        return frames.takeIf { writeStreamFrame(WireWriter(buffer, 0, FRAME), it) }
    }

    private fun StreamManager.at(ms: Long) {
        now = TimeMark(ms * 1_000_000)
    }

    private fun StreamManager.moved(id: Long): Long = sendMovedAt(id).nanos / 1_000_000

    /** The peer's acknowledgment of the stream's own data moves it; sending, and other data once its own is out, do not. */
    @Test fun aStreamMovesByItsOwnAcknowledgedData() {
        val m = manager()
        val a = m.stream()
        val b = m.stream()
        assertEquals(0, m.moved(a), "nothing moved yet")
        m.at(10)
        m.give(a, 100)
        val first = assertNotNull(m.packet())
        assertEquals(0, m.moved(a), "sent is not moved")
        m.at(30)
        m.onFramesAcked(first)
        assertEquals(30, m.moved(a))
        m.give(b, 100)
        val other = assertNotNull(m.packet())
        m.at(50)
        m.onFramesAcked(other)
        assertEquals(30, m.moved(a), "it had nothing waiting")
        assertEquals(50, m.moved(b))
        assertEquals(0, m.moved(400), "no such stream")
    }

    /** Data handed over whole that waits behind an earlier stream's counts what the connection moves, and keeps it once sent. */
    @Test fun negative_dataWaitingForItsTurnMovesWithTheConnection() {
        val m = manager()
        val long = m.stream()
        val short = m.stream()
        m.give(long, 5 * FRAME)
        m.give(short, 100)
        var at = 0L
        while (true) {
            val f = assertNotNull(m.packet())
            if (f.streamId[0] == short) break
            at += 20
            m.at(at)
            m.onFramesAcked(f)
            assertEquals(at, m.moved(short), "it waits its turn")
        }
        assertTrue(at >= 100, "several packets went ahead of it: $at ms")
        assertEquals(at, m.moved(short), "sent: what moved while it waited stays")
        m.at(at + 500)
        assertEquals(at, m.moved(short), "and nothing after it does")
    }

    /** A connection whose peer acknowledges nothing moves nobody, however often it sends. */
    @Test fun negative_aSilentPeerMovesNoWaitingStream() {
        val m = manager()
        val long = m.stream()
        val short = m.stream()
        m.give(long, 3 * FRAME)
        m.give(short, 100)
        m.at(5)
        m.onFramesAcked(assertNotNull(m.packet()))
        val lost = assertNotNull(m.packet())
        repeat(5) {
            // probes with the same data into a dead path
            m.at(100L * (it + 1))
            m.onFramesLost(lost)
            assertNotNull(m.packet())
        }
        generateSequence { m.packet() }.forEach { check(it.streamCount > 0) }
        assertEquals(5, m.moved(long))
        assertEquals(5, m.moved(short))
    }

    /** A stream the peer gives no credit does not move with the others: that wait is the peer's doing. */
    @Test fun negative_aStreamWithoutCreditDoesNotMoveWithTheOthers() {
        val m = manager(streamWindow = 1_000)
        val held = m.stream()
        val other = m.stream()
        assertEquals(1_000, m.give(held, 5_000))
        m.at(10)
        while (true) m.onFramesAcked(m.packet() ?: break)
        assertEquals(10, m.moved(held))
        m.at(200)
        m.give(other, 500)
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(200, m.moved(other))
        assertEquals(10, m.moved(held), "it waits for MAX_STREAM_DATA")
        m.at(300)
        m.onMaxStreamData(held, 2_000)
        m.give(held, 1_000)
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(300, m.moved(held), "the credit moved its data")
    }

    /** A writer without room in the shared send buffer waits for the others' acknowledgments, which move it. */
    @Test fun negative_aWriterWithoutBufferRoomMovesWithTheConnection() {
        val m = manager(sendBuffer = 65_536)
        val full = m.stream()
        val waiting = m.stream()
        assertEquals(65_536, m.give(full, 100_000))
        assertEquals(0, m.give(waiting, 100), "no room")
        m.at(40)
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(40, m.moved(waiting), "room came: what moved while it waited stays")
        m.at(60)
        m.give(full, 100_000)
        assertEquals(0, m.give(waiting, 100), "another took it")
        m.at(80)
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(80, m.moved(waiting))
        m.writerGone(waiting)
        assertEquals(80, m.moved(waiting))
        m.at(500)
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(80, m.moved(waiting), "it waits for nothing any more")
    }

    /**
     * Connection credit others hold unsent is a turn waited for; once all of it is sent, the wait is for the peer's MAX_DATA,
     * and acknowledgments of what went before do not stretch it.
     */
    @Test fun negative_connectionCreditThatIsGoneIsNoTurn() {
        val m = manager(maxData = 3L * FRAME)
        val first = m.stream()
        val waiting = m.stream()
        assertEquals(3 * FRAME, m.give(first, 10 * FRAME))
        assertEquals(0, m.give(waiting, 100), "all the credit is the first's")
        val a = assertNotNull(m.packet())
        m.at(20)
        m.onFramesAcked(a)
        assertEquals(20, m.moved(waiting), "the first's data goes out")
        val rest = generateSequence { m.packet() }.toList()
        m.at(90)
        rest.forEach(m::onFramesAcked)
        assertEquals(20, m.moved(waiting), "no credit left to wait a turn for")
        assertEquals(90, m.moved(first))
        m.at(120)
        m.onMaxData(6L * FRAME)
        m.give(waiting, 100)
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(120, m.moved(waiting))
    }

    /**
     * A writer refused for connection credit that is spent moves with the MAX_DATA that raises it, also when another stream
     * takes all of the new credit. A stream without credit of its own does not: that credit is not what it waits for.
     */
    @Test fun negative_connectionCreditThatComesMovesTheWritersThatWaitedForIt() {
        val m = manager(maxData = 3L * FRAME, streamWindow = 1_000)
        val first = m.stream()
        val waiting = m.stream()
        val held = m.stream()
        m.onMaxStreamData(first, 1L shl 30)
        assertEquals(1_000, m.give(held, 5_000))
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(3 * FRAME - 1_000, m.give(first, 10 * FRAME))
        assertEquals(0, m.give(waiting, 100))
        assertEquals(0, m.give(held, 100), "neither credit")
        for (round in 1..3) {
            // all the credit goes out at once, so its acknowledgments come after the last of it was sent
            val sent = generateSequence { m.packet() }.toList()
            m.at(100L * round)
            sent.forEach(m::onFramesAcked)
            assertEquals(if (round == 1) 0 else 100L * round - 50, m.moved(waiting))
            m.at(100L * round + 50)
            m.onMaxData((3L + round) * FRAME)
            assertEquals(FRAME, m.give(first, 10 * FRAME))
            assertEquals(0, m.give(waiting, 100), "another took it")
            assertEquals(100L * round + 50, m.moved(waiting), "the peer gave credit")
        }
        assertEquals(0, m.moved(held), "it waits for MAX_STREAM_DATA")
    }

    /** MAX_DATA from a peer that acknowledges nothing moves nobody while credit it gave before is unused. */
    @Test fun negative_creditOnTopOfUnusedCreditMovesNobody() {
        val m = manager(maxData = 3L * FRAME)
        val first = m.stream()
        val waiting = m.stream()
        assertEquals(3 * FRAME, m.give(first, 10 * FRAME))
        assertEquals(0, m.give(waiting, 100))
        assertNotNull(m.packet()) // the congestion window has no room for more
        for (round in 1..3) {
            m.at(100L * round)
            m.onMaxData((3L + round) * FRAME)
            assertEquals(FRAME, m.give(first, 10 * FRAME))
            assertEquals(0, m.give(waiting, 100))
            assertEquals(0, m.moved(waiting))
        }
    }

    /** MAX_STREAM_DATA moves the writer refused at that credit, also when the connection's credit then holds it back. */
    @Test fun creditOfItsOwnMovesAStream() {
        val m = manager(maxData = 2_000, streamWindow = 1_000)
        val s = m.stream()
        val other = m.stream()
        assertEquals(1_000, m.give(s, 5_000))
        assertEquals(1_000, m.give(other, 1_000))
        generateSequence { m.packet() }.toList().forEach(m::onFramesAcked)
        m.at(60)
        m.onMaxStreamData(s, 3_000)
        assertEquals(0, m.give(s, 1_000), "no connection credit")
        assertEquals(60, m.moved(s))
        m.at(90)
        m.onMaxStreamData(s, 4_000)
        assertEquals(60, m.moved(s), "it waits for the connection's credit now")
    }

    /** What moved while a writer waited its turn stays counted when that writer gives up, without room having come for it. */
    @Test fun negative_aWriterThatGivesUpKeepsWhatMovedWhileItWaited() {
        val m = manager(maxData = 3L * FRAME)
        val first = m.stream()
        val waiting = m.stream()
        assertEquals(3 * FRAME, m.give(first, 10 * FRAME))
        assertEquals(0, m.give(waiting, 100), "all the credit is the first's")
        m.at(20)
        m.onFramesAcked(assertNotNull(m.packet()))
        m.writerGone(waiting)
        assertEquals(20, m.moved(waiting))
        m.at(40)
        m.onFramesAcked(assertNotNull(m.packet()))
        assertEquals(20, m.moved(waiting), "it waits for nothing any more")
    }

    /** One datagram of [size] bytes. */
    private class OneDatagram(
        private val size: Int,
    ) : DatagramSender {
        private var due = true

        override fun hasPending(): Boolean = due

        override fun onTransmit(packet: DatagramPacketWriter) {
            if (due && packet.write(ByteArray(size), 0, size, 1L)) due = false
        }
    }

    /** Acknowledged datagrams, which go before streams, are the connection moving too: a packet that carries nothing else. */
    @Test fun negative_acknowledgedDatagramsMoveAWaitingStream() {
        KslLoader.ensureLoaded()
        CorePair().use { p ->
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.client.state == ConnectionState.Confirmed && p.client.sendsSettled() })
            val s = p.client.openStream(bidi = true)
            p.client.datagramSender = OneDatagram(100)
            p.poll(p.client, p.toServer, CoreFixtures.clientAddr, toServer = true)
            // written once the datagram left, and not sent: only the datagram's acknowledgment can move it
            p.client.writeStream(s, ByteArray(100), 0, 100, false)
            assertEquals(TimeMark(0), p.client.streamSendMovedAt(s))
            val server = assertNotNull(p.server)
            p.advance(40.milliseconds)
            p.deliver(server, p.toServer)
            p.poll(server, p.toClient, CoreFixtures.serverAddr, toServer = false)
            while (p.toClient.isEmpty()) {
                p.advance(5.milliseconds) // the server's delayed acknowledgment
                server.onTimeout(p.now)
                p.poll(server, p.toClient, CoreFixtures.serverAddr, toServer = false)
            }
            p.deliver(p.client, p.toClient)
            assertEquals(p.now, p.client.streamSendMovedAt(s))
        }
    }

    private companion object {
        const val FRAME = 1200
    }
}
