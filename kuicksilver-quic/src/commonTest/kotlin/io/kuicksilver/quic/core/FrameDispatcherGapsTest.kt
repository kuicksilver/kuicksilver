// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.OneRttFeed
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicLimits
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TestFrame
import io.kuicksilver.quic.nullOneRttFrames
import io.kuicksilver.quic.quicConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class FrameDispatcherGapsTest {
    /**
     * A peer may report every stream it could not open, or a report it takes for lost (RFC 9000 section 13.3), with the same limit:
     * no glitch, and at most one MAX_STREAMS per RTT in answer (section 21.9).
     */
    @Test fun negative_repeatedStreamsBlockedIsFreeAndRateLimited() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val before = p.server!!.stats.glitchTokensSpent
            var answers = 0
            p.filterToClient = { _, b ->
                answers += nullOneRttFrames(b)?.count { it is TestFrame.MaxStreams } ?: 0
                true
            }
            repeat(1500) {
                p.client.testInjectFrames += ONE_RTT to byteArrayOf(0x16, 0x00) // STREAMS_BLOCKED (bidi), limit 0
                p.step()
                p.advance(1.milliseconds)
            }
            assertTrue(p.client.testInjectFrames.isEmpty())
            assertEquals(before, p.server!!.stats.glitchTokensSpent)
            // the RTT is two steps, 2 ms, once the estimate has come down from the handshake's 10 ms
            assertTrue(answers in 100..800, "MAX_STREAMS answers to 1500 reports: $answers")
            assertNull(p.closedReason(p.serverEvents))
        }
    }

    /** [count] packets of [frames], one every 10 us; the packet the server closed at, or null, and the tokens spent. */
    private fun reports(
        count: Int,
        frames: ByteArray,
    ): Pair<Int?, Long> {
        val p = CorePair()
        return p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            OneRttFeed(p).flood(count, 10.microseconds, frames = frames) to p.server!!.stats.glitchTokensSpent
        }
    }

    /**
     * RFC 9000 section 21.9: DATA_BLOCKED, STREAM_DATA_BLOCKED and STREAMS_BLOCKED are free far beyond what an honest peer sends, not
     * without end, and neither a limit that rises from frame to frame nor data beside them changes that.
     */
    @Test fun negative_aFloodOfBlockedReportsIsClosed() {
        for (type in 0x14..0x17) {
            for (data in listOf(byteArrayOf(), STREAM)) {
                val head = if (type == 0x15) byteArrayOf(0x15, 0) else byteArrayOf(type.toByte())
                val many = (0 until 300).map { head + (it % 64).toByte() }.reduce(ByteArray::plus)
                val (n, _) = reports(100, data + many)
                // 16,384 at once and 1000 tokens: 58 packets of 300
                assertTrue(assertNotNull(n, "type $type") in 58..60, "type $type: closed after $n packets")
            }
        }
    }

    /**
     * The same for MAX_DATA, MAX_STREAM_DATA and MAX_STREAMS that raise nothing: section 21.9 asks to "treat excessive quantities of
     * any non-productive packets as indicative of an attack".
     */
    @Test fun negative_aFloodOfLimitsThatRaiseNothingIsClosed() {
        for (type in 0x10..0x13) {
            for (data in listOf(byteArrayOf(), STREAM)) {
                val head = if (type == 0x11) byteArrayOf(0x11, 0) else byteArrayOf(type.toByte())
                val many = (0 until 300).map { head + 0 }.reduce(ByteArray::plus)
                val (n, _) = reports(100, data + many)
                assertTrue(assertNotNull(n, "type $type") in 58..60, "type $type: closed after $n packets")
            }
        }
    }

    /** A stream that is gone has no limit to raise, whatever the frames name; the few that were on their way are free. */
    @Test fun negative_aFloodOfLimitsForAGoneStreamIsClosed() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val server = p.server!!
            val id = server.openStream(bidi = false, StreamPriority.Default)
            server.resetStream(id, 1)
            val feed = OneRttFeed(p)
            val many = (0 until 200).map { byteArrayOf(0x11, id.toByte()) + varint4(VARINT4 + it) }.reduce(ByteArray::plus)
            assertNull(feed.flood(80, 10.microseconds, frames = many))
            assertEquals(0L, server.stats.glitchTokensSpent)
            assertTrue(assertNotNull(feed.flood(50, 10.microseconds, frames = many)) in 6..8)
        }
    }

    /**
     * quic-go 0.66 queues a MAX_STREAMS for every stream that closes and sends the queue from its end: of a batch the first frame raises
     * the limit and the others raise nothing, in that packet and in the next. It sends each again after a loss, too. 500 batches of 50
     * in 250 ms are 24,500 that raise nothing, and every tenth twice: as many as we opened streams.
     */
    @Test fun aMaxStreamsForEachStreamOfOursIsFreeInAnyOrder() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val server = p.server!!
            val feed = OneRttFeed(p)
            val base = VARINT4
            assertNull(feed.flood(1, 10.microseconds, frames = byteArrayOf(0x13) + varint4(base)))
            for (batch in 1..500) {
                repeat(50) { server.openStream(bidi = false, StreamPriority.Default) }
                val limits = (base + batch * 50 downTo base + batch * 50 - 49).toList()
                val again = limits.filter { it % 10 == 0 }.map { it - 50 }
                for (packet in (limits + again).chunked(25)) {
                    val frames = packet.map { byteArrayOf(0x13) + varint4(it) }.reduce(ByteArray::plus)
                    assertNull(feed.flood(1, 160.microseconds, frames = frames), "batch $batch")
                }
            }
            assertEquals(0L, server.stats.glitchTokensSpent)
        }
    }

    /** All streams of ours may close together, and each makes a MAX_STREAMS due: 60,000 of them in 0.6 s, the newest first. */
    @Test fun aMaxStreamsForEachOfManyStreamsThatCloseTogetherIsFree() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val server = p.server!!
            val feed = OneRttFeed(p)
            val many = 60_000
            assertNull(feed.flood(1, 1.milliseconds, frames = byteArrayOf(0x13) + varint4(VARINT4)))
            val ids = List(many) { server.openStream(bidi = false, StreamPriority.Default) }
            for (packet in (many downTo 1).chunked(100)) {
                val frames = packet.map { byteArrayOf(0x13) + varint4(VARINT4 + it) }.reduce(ByteArray::plus)
                assertNull(feed.flood(1, 1.milliseconds, frames = frames), "at ${packet[0]}")
                if (packet[0] == many) ids.forEach { server.resetStream(it, 0) }
            }
            assertEquals(0L, server.stats.glitchTokensSpent)
        }
    }

    /** Limits that rise by a step worth a frame are what a transfer lives on: no number of them is a glitch. */
    @Test fun limitsThatRiseAreFree() {
        val (n, spent) = rising(step = 1024) { byteArrayOf(0x10) + varint4(it) }
        assertNull(n)
        assertEquals(0L, spent)
    }

    /**
     * RFC 9000 section 21.9: messages "can also be used to change and revert state in small or inconsequential ways, such as by sending
     * small increments to flow control limits". A MAX_STREAMS is due when a stream of ours closes, and here none was open.
     */
    @Test fun negative_aFloodOfSmallIncrementsIsClosed() {
        for (type in 0x10..0x13) {
            val head = if (type == 0x11) byteArrayOf(0x11, 0) else byteArrayOf(type.toByte())
            val (n, _) = rising(step = if (type < 0x12) 1023 else 1) { head + varint4(it) }
            assertTrue(assertNotNull(n, "type $type") in 174..176, "type $type: closed after $n packets")
        }
    }

    /** 200 packets of 100 frames, each with a limit [step] above the last; the packet the server closed at, and the tokens spent. */
    private fun rising(
        step: Int,
        frame: (Int) -> ByteArray,
    ): Pair<Int?, Long> {
        val p = CorePair()
        return p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val feed = OneRttFeed(p)
            assertNull(feed.flood(1, 10.microseconds, frames = frame(VARINT4)))
            val closed =
                (1..200).firstOrNull { i ->
                    val frames = (0 until 100).map { frame(VARINT4 + (i * 100 + it) * step) }.reduce(ByteArray::plus)
                    feed.flood(1, 10.microseconds, frames = frames) != null
                }
            closed to p.server!!.stats.glitchTokensSpent
        }
    }

    /** A packet refused for its STREAM frame was paid for by the frames ahead of it. */
    @Test fun negative_reportsInRefusedPacketsAreCounted() {
        val p = CorePair(serverQuic = quicConfig { limits = QuicLimits(reassemblyRangesPerStream = 1) })
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val feed = OneRttFeed(p)
            assertNull(feed.flood(1, 10.microseconds, frames = byteArrayOf(0x0e, 0, 10, 1, 7)))
            val many = (0 until 300).map { byteArrayOf(0x14, 0) }.reduce(ByteArray::plus)
            val n = feed.flood(100, 10.microseconds, frames = many + byteArrayOf(0x0e, 0, 20, 1, 7), refused = true)
            assertTrue(assertNotNull(n) in 58..60, "closed after $n packets")
        }
    }

    /** [n] below 2^30 as a four-byte variable-length integer. */
    private fun varint4(n: Int) = ByteArray(4) { (n ushr 8 * (3 - it)).toByte() }.also { it[0] = (it[0].toInt() or 0x80).toByte() }

    /** An ACK that acknowledges nothing new makes no room for them: 5800 packets of three. */
    @Test fun negative_limitsBesideAnOldAcknowledgementAreCounted() {
        val ack = byteArrayOf(0x02, 0, 0, 0, 0)
        val (n, _) = reports(7000, ack + byteArrayOf(0x10, 0, 0x12, 0, 0x13, 0))
        assertTrue(assertNotNull(n) in 5700..6000, "closed after $n packets")
    }

    /** Stream data makes room in its own packet only. */
    @Test fun negative_blockedReportsInThePacketsAfterStreamDataAreCounted() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val feed = OneRttFeed(p)
            assertNull(feed.flood(1, 10.microseconds, frames = STREAM))
            val n = feed.flood(7000, 10.microseconds, frames = byteArrayOf(0x14, 0, 0x14, 0, 0x14, 0))
            assertTrue(assertNotNull(n) in 5700..6000, "closed after $n packets of three")
        }
    }

    /** [count] packets, each with the next byte of stream 0 and [frames]; the packet the server closed at, or null. */
    private fun withNewData(
        p: CorePair,
        count: Int,
        frames: ByteArray,
    ): Int? {
        val feed = OneRttFeed(p)
        for (i in 0 until count) {
            val data = byteArrayOf(0x0e, 0) + varint4(i) + byteArrayOf(1, 7)
            if (feed.flood(1, 10.microseconds, frames = frames + data) != null) return i + 1
        }
        return null
    }

    /** quiche reports DATA_BLOCKED in almost every packet of a download: one beside new stream data is free at any rate. */
    @Test fun aBlockedReportOfEachKindBesideNewStreamDataIsFree() {
        val all = byteArrayOf(0x14, 0, 0x15, 0, 0, 0x16, 0)
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            assertNull(withNewData(p, 7000, all))
            assertEquals(0L, p.server!!.stats.glitchTokensSpent)
        }
        assertEquals(null to 0L, reports(1, all))
    }

    /** A STREAM frame that brings nothing makes no room: a repeat, an empty one, a repeated FIN. */
    @Test fun negative_blockedReportsBesideARepeatedStreamFrameAreCounted() {
        val all = byteArrayOf(0x14, 0, 0x15, 0, 0, 0x16, 0)
        for (stream in listOf(STREAM, byteArrayOf(0x0a, 0, 0), byteArrayOf(0x0b, 0, 0))) {
            val (n, _) = reports(7000, all + stream)
            assertTrue(assertNotNull(n) in 5700..6000, "closed after $n packets")
        }
    }

    /**
     * RFC 9000 section 4.1: a blocked sender "SHOULD send a STREAM_DATA_BLOCKED or DATA_BLOCKED frame", once for each limit it reaches:
     * however fast we raise the limits, one report for each is free.
     */
    @Test fun aBlockedReportForEachLimitWeRaiseIsFree() {
        val p =
            CorePair(
                serverQuic =
                    quicConfig {
                        flowControl {
                            initialStreamWindow = 4096
                            maxStreamWindow = 4096
                        }
                    },
            )
        p.use { _ ->
            assertTrue(p.handshake())
            p.runUntil(300.milliseconds) { false }
            val server = p.server!!
            val feed = OneRttFeed(p)
            val buf = ByteArray(2048)
            for (i in 0 until 25_000) {
                val data = byteArrayOf(0x0e, 0) + varint4(i * 1024) + byteArrayOf(0x44, 0) + ByteArray(1024)
                assertNull(feed.flood(1, 5.microseconds, frames = data))
                assertEquals(1024, server.readStream(0, buf, 0, buf.size))
                assertNull(feed.flood(1, 5.microseconds, frames = byteArrayOf(0x15, 0) + varint4(i * 1024 + 5120)), "report $i")
            }
            assertEquals(0L, server.stats.glitchTokensSpent)
        }
    }

    /**
     * RFC 9221 section 3: max_datagram_frame_size is "the maximum size of a DATAGRAM frame (including the frame type, length, and
     * payload)"; a frame above it is PROTOCOL_VIOLATION. With a Length field (type 0x31, a two-byte varint for 97 and 98 bytes) the
     * limit 100 takes 97 payload bytes, not 98.
     */
    @Test fun negative_datagramWithLengthFieldCountsTheFieldAgainstTheLimit() {
        for ((payload, ok) in listOf(97 to true, 98 to false)) {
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
                val frame = byteArrayOf(0x31, 0x40, payload.toByte()) + ByteArray(payload) { 0x61 }
                val d = ping.copyOf(header) + frame + ping.copyOfRange(ping.size - 16, ping.size)
                val b = PacketBuffer.of(d)
                try {
                    s.handleDatagram(b, d.size, io.kuicksilver.quic.CoreFixtures.clientAddr, io.kuicksilver.quic.Ecn.NotEct, p.now)
                } finally {
                    b.close()
                }
                val reason = p.closedReason(generateSequence { s.nextEvent() }.toList())
                if (ok) {
                    assertNull(reason, "a ${payload + 3}-byte frame fits max_datagram_frame_size 100")
                } else {
                    assertEquals(0x0aL, assertIs<QuicException.ConnectionLost.TransportClosed>(reason).code)
                }
            }
        }
    }

    private companion object {
        /** The 1-RTT level of `ConnectionCore.testInjectFrames`. */
        const val ONE_RTT = 3

        /** STREAM with a length: one byte at offset 0 of stream 0, a repeat after the first. */
        val STREAM = byteArrayOf(0x0a, 0, 1, 7)

        /** Above every limit a connection starts with. */
        const val VARINT4 = 1 shl 29
    }
}
