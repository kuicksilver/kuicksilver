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
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.DatagramPacketWriter
import io.kuicksilver.quic.DatagramSender
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.localTransportParameters
import io.kuicksilver.tls.TlsRole
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** RFC 9221: DATAGRAM frames in the core — transport parameter, payload limit, transmit hook, no retransmission, bounded receive queue. */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class DatagramCoreTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Sends the queued payloads once each, records callbacks. */
    private class Sender : DatagramSender {
        val queue = ArrayDeque<Pair<ByteArray, Long>>()
        val acked = ArrayList<Long>()
        val lost = ArrayList<Long>()
        var transmits = 0
        var writes = 0
        var onTransmitCheck: (() -> Unit)? = null

        override fun onTransmit(packet: DatagramPacketWriter) {
            transmits++
            onTransmitCheck?.invoke()
            while (true) {
                val (d, id) =
                    queue.firstOrNull()
                        ?: break
                ; if (packet.remaining < d.size) break
                if (!packet.write(d, 0, d.size, id)) break
                queue.removeFirst()
                writes++
            }
        }

        override fun onAcked(id: Long) {
            acked += id
        }

        override fun onLost(id: Long) {
            lost += id
        }
    }

    /** One datagram with an RFC 9218 [urgency]; records how far stream [watch] had been sent when the datagram was written. */
    private class UrgentSender(
        private val urgency: Int,
        private val core: () -> ConnectionCore,
        private val watch: Long,
    ) : DatagramSender {
        var pending = true
        var streamSentAtDatagram = -1L

        override fun hasPending(): Boolean = pending

        override fun nextUrgency(): Int = if (pending) urgency else -1

        override fun onTransmit(packet: DatagramPacketWriter) {
            if (!pending || packet.remaining < 10) return
            streamSentAtDatagram = core().streams.sentEndForTest(watch)
            if (packet.write(ByteArray(10) { 4 }, 0, 10, 1L)) pending = false
        }
    }

    /**
     * Where the datagram of [datagramUrgency] goes among 3000 bytes of a stream of [streamPriority], queued together: the
     * stream's bytes sent before it.
     */
    private fun streamBytesBeforeDatagram(
        datagramUrgency: Int,
        streamPriority: StreamPriority,
    ): Long {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val id = p.client.openStream(bidi = false, streamPriority)
            assertEquals(3000, p.client.writeStream(id, ByteArray(3000) { 1 }, 0, 3000, fin = true))
            val s = UrgentSender(datagramUrgency, { p.client }, id)
            p.client.datagramSender = s
            assertTrue(p.runUntil(2.seconds) { !s.pending }, "the datagram went")
            return s.streamSentAtDatagram
        }
    }

    /**
     * draft-ietf-webtrans-http3-16 section 3.4 applies RFC 9218 section 10 to a session's datagrams: a datagram of urgency 5
     * does not preempt the data of a more urgent stream (urgency 1), which all goes first.
     */
    @Test fun negative_datagramDoesNotPreemptMoreUrgentStreamData() {
        assertEquals(3000L, streamBytesBeforeDatagram(datagramUrgency = 5, StreamPriority(1)))
    }

    /** Stream data of the same or a lower urgency waits behind the datagram (it is unreliable and latency-sensitive). */
    @Test fun datagramGoesAheadOfStreamDataOfTheSameOrLowerUrgency() {
        assertEquals(0L, streamBytesBeforeDatagram(datagramUrgency = 5, StreamPriority(5)))
        assertEquals(0L, streamBytesBeforeDatagram(datagramUrgency = 5, StreamPriority(6, incremental = true)))
    }

    /** Without an urgency (-1, the default) a datagram goes ahead of every stream, as before. */
    @Test fun datagramWithoutUrgencyGoesFirst() {
        assertEquals(0L, streamBytesBeforeDatagram(datagramUrgency = -1, StreamPriority(0)))
    }

    private fun readAll(c: ConnectionCore): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        val buf = ByteArray(2000)
        while (true) {
            val n = c.readDatagram(buf, 0)
            if (n <
                0
            ) {
                break
            }
            out += buf.copyOf(n)
        }
        return out
    }

    @Test fun maxDatagramFrameSizeAdvertised() {
        assertEquals(
            65_535L,
            QuicConfig.Default.localTransportParameters(TlsRole.Client, ConnectionId(ByteArray(8)), null).maxDatagramFrameSize,
        )
        assertEquals(
            0L,
            quicConfig {
                datagrams { maxFrameSize = null }
            }.localTransportParameters(
                TlsRole.Client,
                ConnectionId(ByteArray(8)),
                null,
            ).maxDatagramFrameSize,
            "0 means the parameter is absent",
        )
        assertEquals(128, QuicConfig.Default.datagramReceiveQueue)
    }

    @Test fun payloadLimitFromMtuAndPeer() {
        // min(peer max_datagram_frame_size, MTU - short header (1 + 8 + 4) - tag 16) minus the frame header (type + length varint) minus 32 bytes kept for a short ACK next to it
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            assertEquals(1200 - 29 - 3 - 32, p.client.maxDatagramPayload)
            assertEquals(1136, p.server!!.maxDatagramPayload)
        }
        val q = CorePair(serverQuic = quicConfig { datagrams { maxFrameSize = 500 } })
        q.use { _ ->
            assertTrue(q.handshake())
            // the peer's limit binds, not the packet: the whole 500-byte frame is allowed (type, 2-byte Length, 497 bytes), and
            // it still leaves far more than 32 bytes of the packet for an ACK
            assertEquals(497, q.client.maxDatagramPayload)
        }
    }

    /**
     * RFC 9221 section 3: "A value greater than 0 indicates that the endpoint supports the DATAGRAM frame types and is willing
     * to receive such frames on this connection", the value being "the maximum size of a DATAGRAM frame (including the frame
     * type, length, and payload)". A small limit is still support: the payload is what the frame leaves, and the 32 bytes kept
     * for an ACK beside a packet-sized datagram do not come out of it.
     */
    @Test fun aSmallPeerLimitStillCarriesDatagrams() {
        for ((limit, payload) in listOf(2L to 0, 3L to 1, 10L to 8, 34L to 32, 66L to 63, 67L to 64)) {
            val p = CorePair(serverQuic = quicConfig { datagrams { maxFrameSize = limit } })
            p.use { _ ->
                assertTrue(p.handshake())
                assertEquals(payload, p.client.maxDatagramPayload, "limit $limit")
                val s = Sender()
                s.queue += ByteArray(payload) { 9 } to 1L
                p.client.datagramSender = s
                assertTrue(p.runUntil(2.seconds) { s.acked.isNotEmpty() }, "limit $limit: the datagram was acknowledged")
                assertEquals(listOf(List(payload) { 9.toByte() }), readAll(p.server!!).map { it.toList() })
                assertNull(p.server!!.closedReason, "limit $limit: the server took the frame")
            }
        }
    }

    /** A limit of 1 leaves no room for a DATAGRAM frame with a Length field (the only one this sender writes): nothing is sent. */
    @Test fun aPeerLimitOfOneByteTakesNoDatagram() {
        val p = CorePair(serverQuic = quicConfig { datagrams { maxFrameSize = 1 } })
        p.use { _ ->
            assertTrue(p.handshake())
            assertEquals(0, p.client.maxDatagramPayload)
            val s = Sender()
            s.queue += ByteArray(0) to 1L
            p.client.datagramSender = s
            p.runUntil(500.milliseconds) { false }
            assertEquals(0, s.transmits, "the sender is never asked")
            assertNull(p.server!!.closedReason)
        }
    }

    @Test fun peerWithoutSupportGivesZero() {
        val p = CorePair(serverQuic = quicConfig { datagrams { maxFrameSize = null } })
        p.use { _ ->
            assertTrue(p.handshake())
            assertEquals(0, p.client.maxDatagramPayload)
            assertTrue(p.server!!.maxDatagramPayload > 0)
        }
    }

    @Test fun onTransmitCalledAtPacketAssembly() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val s = Sender()
            s.queue += ByteArray(300) { 7 } to 1L
            p.client.datagramSender = s
            assertTrue(
                p.runUntil(2.seconds) {
                    p.serverEvents.any { it is ConnectionEvent.DatagramsReadable }
                },
                "the server reports a readable datagram",
            )
            val got = readAll(p.server!!)
            assertEquals(1, got.size)
            assertContentEquals(ByteArray(300) { 7 }, got[0])
            assertEquals(1, s.writes)
            assertTrue(s.transmits >= 1)
            assertEquals(-1, p.server!!.readDatagram(ByteArray(10), 0), "queue empty")
        }
    }

    /** The event comes for each datagram that arrives in an empty queue, whether the reader asked once more or not. */
    @Test fun readableIsRaisedAgainOnceTheQueueWasEmptied() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val s = Sender()
            p.client.datagramSender = s
            val server = p.server!!

            fun raised() = p.serverEvents.count { it is ConnectionEvent.DatagramsReadable }
            for (i in 1..3) {
                s.queue += ByteArray(20) { i.toByte() } to i.toLong()
                assertTrue(p.runUntil(2.seconds) { server.datagramQueue.size == 1 })
                assertEquals(i, raised())
                assertEquals(20, server.readDatagram(ByteArray(100), 0))
            }
        }
    }

    @Test fun ackedCallback() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val s = Sender()
            s.queue += ByteArray(10) to 42L
            p.client.datagramSender = s
            assertTrue(p.runUntil(2.seconds) { s.acked.isNotEmpty() })
            assertEquals(listOf(42L), s.acked)
            assertTrue(s.lost.isEmpty())
        }
    }

    @Test fun datagramNeverRetransmitted() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val s = Sender()
            s.queue += ByteArray(10) { 9 } to 5L
            var dropped = false
            p.filterToServer = { _, _ ->
                if (!dropped && s.writes == 1) {
                    dropped = true
                    false
                } else {
                    true
                }
            } // the datagram's packet vanishes
            p.client.datagramSender = s
            assertTrue(p.runUntil(5.seconds) { s.lost.isNotEmpty() }, "the loss is reported")
            assertEquals(listOf(5L), s.lost)
            p.runUntil(1.seconds) { false }
            assertTrue(readAll(p.server!!).isEmpty(), "nothing was resent (RFC 9221 section 5)")
            assertEquals(1, s.writes)
        }
    }

    @Test fun datagramsRespectCongestionWindow() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val id = p.client.openStream(true)
            p.client.writeStream(id, ByteArray(200_000), 0, 200_000, false)
            val s = Sender()
            var violations = 0
            s.onTransmitCheck =
                { if (p.client.stats.bytesInFlight >= p.client.stats.cwnd) violations++ }
            repeat(50) { s.queue += ByteArray(100) to it.toLong() }
            p.client.datagramSender = s
            assertTrue(p.runUntil(5.seconds) { s.writes == 50 })
            assertEquals(0, violations, "onTransmit never runs while the window is full")
        }
    }

    @Test fun negative_datagramInHandshakeLevel() {
        val p = CorePair()
        p.use { _ ->
            p.client.testInjectDatagramInHandshake = true
            assertTrue(p.runUntil(2.seconds) { p.closedReason(p.serverEvents) != null })
            val r = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closedReason(p.serverEvents))
            assertEquals(0x0aL, r.code)
        }
    }

    @Test fun datagramAboveAdvertisedSizeIsProtocolViolation() {
        // RFC 9221 section 3: a DATAGRAM frame larger than our max_datagram_frame_size is PROTOCOL_VIOLATION
        val p = CorePair(serverQuic = quicConfig { datagrams { maxFrameSize = 100 } })
        p.use { _ ->
            assertTrue(p.handshake())
            p.client.testInjectDatagramBytes = 500
            assertTrue(p.runUntil(2.seconds) { p.closedReason(p.serverEvents) != null })
            val r = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closedReason(p.serverEvents))
            assertEquals(0x0aL, r.code)
        }
    }

    @Test fun receiveQueueDropsOldestAt128() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val s = Sender()
            repeat(200) { i ->
                s.queue +=
                    ByteArray(4) { (i shr (8 * it)).toByte() } to i.toLong()
            }
            p.client.datagramSender = s
            assertTrue(p.runUntil(10.seconds) { s.acked.size == 200 })
            p.runUntil(200.milliseconds) { false }
            val got = readAll(p.server!!)
            assertEquals(128, got.size, "the queue keeps the newest 128")
            assertEquals(72L, p.server!!.stats.datagramsDropped)
            assertEquals(72, got[0][0].toInt() and 0xff or ((got[0][1].toInt() and 0xff) shl 8), "the first kept datagram is number 72")
            assertEquals(
                199,
                got[127][0].toInt() and 0xff or ((got[127][1].toInt() and 0xff) shl 8),
            )
        }
    }

    /** A datagram of exactly `maxDatagramPayload` must still go out while ACKs are being sent, without an ACK-only storm. */
    @Test fun maxSizeDatagramDeliveredWhileAcking() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            val sid = p.server!!.openStream(true)
            p.server!!.writeStream(sid, ByteArray(20_000), 0, 20_000, false)
            p.runUntil(300.milliseconds) { false } // the client now has ACKs to send with every packet
            val size = p.client.maxDatagramPayload
            val s = Sender()
            s.queue += ByteArray(size) { 3 } to 1L
            p.client.datagramSender = s
            val sentBefore = p.client.stats.packetsSent
            assertTrue(
                p.runUntil(3.seconds) {
                    readAll(p.server!!).any {
                        it.size == size
                    }
                },
                "the full-size datagram was delivered (writes ${s.writes}, transmits ${s.transmits}, lost ${s.lost})",
            )
            assertEquals(emptyList(), s.lost, "it arrived at the first try")
            assertEquals(1, s.writes)
            assertTrue(
                p.client.stats.packetsSent - sentBefore < 200,
                "no ACK-only storm: ${p.client.stats.packetsSent - sentBefore} packets",
            )
        }
    }

    /** A pair whose client keeps [ranges] or more ACK ranges it already reported, with nothing to acknowledge or in flight. */
    private fun withManyAckRanges(
        ranges: Int = 20,
        clientQuic: QuicConfig = QuicConfig.Default,
        mtu: Int = 1200,
        block: (CorePair) -> Unit,
    ) {
        val p = CorePair(clientQuic = clientQuic)
        p.use { _ ->
            assertTrue(p.handshake())
            if (mtu > 1200) {
                p.client.setPathCapabilities(
                    PathId.Initial,
                    IoCapabilities(ecnSend = false, ecnReceive = false, gsoMaxSegments = 1, gro = false, df = true, batch = 1),
                )
                p.client.writeStream(p.client.openStream(true), ByteArray(10), 0, 10, false) // the search begins with data
                assertTrue(p.runUntil(10.seconds) { p.client.stats.pathMtu == mtu }, "mtu ${p.client.stats.pathMtu}")
            }
            p.runUntil(1.seconds) { false }
            val server = p.server!!
            val sid = server.openStream(true)
            var k = 0
            p.filterToClient = { _, _ -> k++ % 2 == 0 }
            repeat(3 * ranges) {
                server.writeStream(sid, ByteArray(10), 0, 10, false)
                p.step()
                p.advance(1.milliseconds)
            }
            p.filterToClient = { _, _ -> true }
            p.runUntil(2.seconds) { false }
            assertTrue(p.client.stats.ackRanges >= ranges, "ranges ${p.client.stats.ackRanges}")
            assertEquals(0L, p.client.stats.bytesInFlight)
            block(p)
        }
    }

    /**
     * A full-size datagram beside an ACK of many ranges that is not owed: the datagram leaves at once, with the ranges that still fit
     * (RFC 9000 section 13.2.3), also when stream data waits with it, and no packet acknowledges alone (section 13.2.1).
     */
    @Test fun negative_anAckThatIsNotOwedLeavesTheDatagramItsRoom() {
        for (withStream in listOf(false, true)) {
            withManyAckRanges { p ->
                val s = Sender()
                repeat(3) { s.queue += ByteArray(p.client.maxDatagramPayload) { 3 } to it.toLong() }
                p.client.datagramSender = s
                if (withStream) {
                    val id = p.client.openStream(bidi = false, StreamPriority.Default)
                    p.client.writeStream(id, ByteArray(500), 0, 500, false)
                }
                val batch = PacketBatch(32)
                val n = p.client.poll(batch, p.now)
                assertEquals(3, s.writes, "stream $withStream: $n packets")
                assertEquals(if (withStream) 4 else 3, n, "stream $withStream")
                batch.close()
            }
        }
    }

    /** A window that has room for a smaller datagram only: nothing leaves in the waiting one's place, and it goes once the window opened. */
    @Test fun negative_aDatagramThatWaitsForTheWindowSendsNoAckInItsPlace() =
        withManyAckRanges(clientQuic = quicConfig { congestionController = { PathFrameBoundTest.FixedWindow() } }, mtu = 1452) { p ->
            val s = Sender()
            val size = p.client.maxDatagramPayload
            s.queue += ByteArray(size) { 3 } to 1L
            p.client.datagramSender = s
            val cc = assertIs<PathFrameBoundTest.FixedWindow>(p.client.cc)
            val batch = PacketBatch(32)
            for (room in listOf(1200L, 1300L, 1400L)) {
                cc.cwnd = cc.bytesInFlight + room
                assertEquals(0, p.client.poll(batch, p.now), "room $room")
            }
            cc.cwnd = cc.bytesInFlight + 1452
            assertEquals(1, p.client.poll(batch, p.now))
            assertEquals(1, s.writes)
            batch.close()
        }

    /** The same with an ACK that is owed: it goes whole, in one packet, and the datagram in the next one. */
    @Test fun anOwedAckOfManyRangesGoesOnceBeforeTheDatagram() =
        withManyAckRanges { p ->
            val server = p.server!!
            server.writeStream(server.openStream(true), ByteArray(10), 0, 10, false)
            p.poll(server, p.toClient, CoreFixtures.serverAddr, false)
            p.deliver(p.client, p.toClient)
            val s = Sender()
            s.queue += ByteArray(p.client.maxDatagramPayload) { 3 } to 1L
            p.client.datagramSender = s
            val batch = PacketBatch(32)
            assertEquals(2, p.client.poll(batch, p.now))
            assertEquals(1, s.writes)
            batch.close()
        }

    /** RFC 9221 section 3: max_datagram_frame_size covers the whole frame; a type 0x30 frame (no Length field) of exactly that size is accepted, one byte more is not. */
    @Test fun typeWithoutLengthAtExactMax() {
        for ((payload, ok) in listOf(99 to true, 100 to false)) {
            val p = CorePair(serverQuic = quicConfig { datagrams { maxFrameSize = 100 } })
            p.use { _ ->
                assertTrue(p.handshake())
                p.runUntil(100.milliseconds) { false }
                val s = p.server!!
                p.client.timers.keepAlivePending = true
                p.batch.clear()
                check(p.client.poll(p.batch, p.now) == 1)
                val ping = p.batch.buffer(0).toByteArray(p.batch.length(0))
                val header = 1 + 8 + (ping[0].toInt() and 0x03) + 1 // Null crypto: plaintext header, the tag carries the packet number
                val d = ping.copyOf(header) + byteArrayOf(0x30) + ByteArray(payload) { 0x61 } + ping.copyOfRange(ping.size - 16, ping.size)
                val b = PacketBuffer.of(d)
                try {
                    s.handleDatagram(b, d.size, io.kuicksilver.quic.CoreFixtures.clientAddr, io.kuicksilver.quic.Ecn.NotEct, p.now)
                } finally {
                    b.close()
                }
                if (ok) {
                    assertNull(
                        p.closedReason(generateSequence { s.nextEvent() }.toList()),
                        "a ${payload + 1}-byte frame fits max_datagram_frame_size 100",
                    )
                    assertEquals(payload, s.readDatagram(ByteArray(200), 0))
                } else {
                    assertEquals(
                        0x0aL,
                        assertIs<QuicException.ConnectionLost.TransportClosed>(
                            p.closedReason(
                                generateSequence {
                                    s.nextEvent()
                                }.toList(),
                            ),
                        ).code,
                    )
                }
            }
        }
    }
}
