// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.stream

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.flow.RecvFlowController
import io.kuicksilver.quic.flow.SendFlowController
import io.kuicksilver.quic.flow.StreamLimits
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.TlsRole
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The connection's receive window with data nobody reads (RFC 9000 sections 4.1 and 4.2): on a client, streams the
 * application leaves unread do not take the credit the connection's other streams need, up to `maxConnectionWindow` unread
 * in all; on a server the window follows the application's reading alone, since the peer opens the streams.
 */
class UnreadDataCreditTest {
    private val frame = 16_384
    private val streamWindow = 524_288

    /** [streams] streams the client opened (a server: its peer did), and the connection limit the peer was told. */
    private class Side(
        role: TlsRole,
        config: QuicConfig,
        streams: Int,
    ) {
        val m =
            StreamManager(
                role,
                config,
                RecvFlowController(config.initialConnectionWindow, config.maxConnectionWindow),
                SendFlowController(1L shl 40),
                StreamLimits(role, config.maxBidiStreams, config.maxUniStreams),
            )
        val ids: List<Long>
        val sent = HashMap<Long, Long>()
        var limit = config.initialConnectionWindow
        val updates = ArrayList<Long>()

        /** What the peer may still send on the connection. */
        val credit: Long get() = limit - sent.values.sum()

        init {
            m.applyPeerParameters(1L shl 40, 1L shl 40, 1L shl 40, 100, 100)
            ids = List(streams) { if (role == TlsRole.Client) m.open(bidi = true, StreamPriority.Default) else 4L * it }
        }

        fun data(
            id: Long,
            size: Int,
            fin: Boolean = false,
        ) {
            val at = sent[id] ?: 0L
            val b = PacketBuffer.allocate(size + 1)
            try {
                m.onStream(id, at, b, 0, size, fin)
            } finally {
                b.close()
            }
            sent[id] = at + size
            update()
        }

        fun fill(
            id: Long,
            size: Int,
            step: Int = 16_384,
        ) = repeat(size / step) { data(id, step) }

        fun read(
            id: Long,
            size: Int,
        ): Int {
            val n = m.read(id, ByteArray(size), 0, size)
            update()
            return n
        }

        fun update() {
            while (true) {
                val c = m.takeControlFrame() ?: break
                if (c.kind == ControlKind.MaxData) {
                    assertTrue(c.a > limit, "a MAX_DATA raises the limit: ${c.a} after $limit")
                    limit = c.a
                    updates += c.a
                }
                m.releaseControlFrame(c)
            }
            assertEquals(m.connectionLimit, limit, "the limit is what the peer was told")
            assertNull(m.invariantViolationForTest())
        }
    }

    private fun client(
        streams: Int,
        config: QuicConfig = QuicConfig.Default,
    ) = Side(TlsRole.Client, config, streams)

    @Test fun negative_unreadStreamsLeaveTheConnectionCreditForOthers() {
        val s = client(3)
        for (id in s.ids) s.fill(id, streamWindow) // each to its stream's window
        assertTrue(s.credit > 0)
        assertTrue(s.updates.size <= 4, "an update for a good part of the window, never one per frame: ${s.updates}")
    }

    @Test fun oneUnreadStreamMovesNoWindow() {
        val s = client(1)
        s.fill(s.ids[0], streamWindow)
        assertEquals(emptyList(), s.updates)
    }

    @Test fun negative_unreadDataStaysWithinTheLargestConnectionWindow() {
        val max = 1_000_000L
        val s = client(4, quicConfig { flowControl { maxConnectionWindow = max } })
        for (id in s.ids) {
            while (s.credit > 0 && (s.sent[id] ?: 0L) < streamWindow) {
                s.data(id, minOf(s.credit, streamWindow - (s.sent[id] ?: 0L), frame.toLong()).toInt())
            }
        }
        assertEquals(max, s.sent.values.sum())
        assertEquals(0, s.credit)
        val e = assertFailsWith<QuicWireException> { s.data(s.ids[3], 1) }
        assertEquals(TransportError.FLOW_CONTROL_ERROR, e.code)
        // what one stream's reader took goes back at once: its stream may have nothing else to go on with
        s.read(s.ids[0], 2_000)
        assertEquals(2_000, s.credit)
        // but not in tiny steps (section 4.2)
        s.data(s.ids[3], 2_000)
        s.read(s.ids[0], 100)
        assertEquals(0, s.credit)
        s.read(s.ids[0], 1_000)
        assertEquals(1_100, s.credit)
    }

    @Test fun negative_aConnectionWindowThatMayNotGrowFollowsTheReading() {
        val s = client(2, quicConfig { flowControl { maxConnectionWindow = 786_432 } })
        s.fill(s.ids[0], streamWindow)
        s.fill(s.ids[1], 262_144)
        assertEquals(0, s.credit)
        assertEquals(emptyList(), s.updates)
    }

    @Test fun negative_aServersConnectionWindowFollowsTheReadingAlone() {
        val s = Side(TlsRole.Server, QuicConfig.Default, 2)
        s.fill(s.ids[0], streamWindow)
        s.fill(s.ids[1], 262_144)
        assertEquals(emptyList(), s.updates)
        assertEquals(0, s.credit)
    }

    /** What a stream holds goes back once when it is given up, whatever credit went past it before. */
    @Test fun negative_aStreamGivenUpReturnsItsUnreadDataOnce() {
        val max = 1_048_576L
        for (reset in listOf(true, false)) {
            val s = client(3, quicConfig { flowControl { maxConnectionWindow = max } })
            s.fill(s.ids[0], streamWindow)
            s.fill(s.ids[1], streamWindow)
            assertEquals(0, s.credit)
            if (reset) s.m.onResetStream(s.ids[0], 0, streamWindow.toLong()) else s.m.stopSending(s.ids[0], 0)
            s.update()
            assertEquals(max, s.m.connectionLimit - s.m.connCreditedForTest, "the whole of it, once")
            s.fill(s.ids[2], streamWindow)
            assertEquals(0, s.credit)
        }
    }

    /** The bytes up to a RESET_STREAM_AT's reliable size stay unread, the rest of its final size is charged at once. */
    @Test fun negative_aStreamResetAtLeavesTheConnectionCreditForOthers() {
        val s = client(2)
        s.fill(s.ids[0], 262_144)
        s.fill(s.ids[1], 262_144)
        assertEquals(emptyList(), s.updates)
        s.m.onResetStreamAt(s.ids[0], 0, streamWindow.toLong(), 262_144)
        s.sent[s.ids[0]] = streamWindow.toLong()
        s.update()
        assertTrue(s.credit >= 262_144, "${s.credit}")
    }

    /** Any order of data, reads and ends: the credit granted and the data held never pass the largest window. */
    @Test fun negative_creditAndUnreadDataNeverPassTheLargestWindow() {
        for (seed in 0 until 50) {
            val random = Random(seed)
            // also windows of a few packets
            val initial = if (seed % 2 == 0) 786_432L else random.nextLong(4, 20_000)
            val max = random.nextLong(initial, initial * 4)
            val s =
                client(
                    60,
                    quicConfig {
                        flowControl {
                            initialConnectionWindow = initial
                            maxConnectionWindow = max
                        }
                    },
                )
            val live = s.ids.toMutableList()
            val unread = HashMap<Long, Long>()
            repeat(1_500) {
                s.m.now = TimeMark(s.m.now.nanos + random.nextLong(1_000_000))
                val id = live[random.nextInt(minOf(8, live.size))]
                val held = unread[id] ?: 0L
                when (random.nextInt(40)) {
                    in 0..23 -> {
                        val n = minOf(s.credit, streamWindow - held, random.nextLong(1, frame + 1L)).toInt()
                        if (n > 0) {
                            s.data(id, n)
                            unread[id] = held + n
                        }
                    }

                    in 24..37 -> {
                        val n = random.nextInt(held.toInt() + 1)
                        if (n > 0) unread[id] = held - s.read(id, n)
                    }

                    38 -> {
                        while ((unread[id] ?: 0L) > 0) unread[id] = unread.getValue(id) - s.read(id, 65_536)
                    }

                    else -> {
                        if (live.size > 8) {
                            if (random.nextBoolean()) s.m.stopSending(id, 0) else s.m.onResetStream(id, 0, s.sent[id] ?: 0L)
                            s.update()
                            live -= id
                            unread -= id
                        }
                    }
                }
                val all = unread.values.sum()
                assertTrue(s.credit + all <= max, "seed $seed: ${s.credit} + $all of $max")
                assertTrue(s.credit > 0 || all > max - initial / 4 - 1_024, "seed $seed: no credit with $all of $max unread")
            }
        }
    }

    /**
     * Over the wire, every third datagram to the server lost while two streams wait for their reader: a third is served
     * whole, and so are the two once they are read.
     */
    @Test fun negative_aThirdStreamIsServedWhileTwoWaitForTheirReader() {
        for (loss in listOf(false, true)) {
            CorePair().use { p ->
                assertTrue(p.handshake())
                p.runUntil(200.milliseconds) { false }
                if (loss) p.filterToServer = { index, _ -> index % 3 != 0 }
                val size = 1 shl 20
                val ids = List(3) { p.client.openStream(bidi = true, StreamPriority.Default) }
                for (id in ids) assertEquals(1, p.client.writeStream(id, ByteArray(1), 0, 1, true))
                val written = HashMap<Long, Int>()
                val read = HashMap<Long, Int>()
                val data = ByteArray(65_536)
                val buf = ByteArray(65_536)

                fun serve(which: List<Long>) {
                    for (id in which) {
                        while (p.server!!.streams.isOpen(id)) {
                            val at = written[id] ?: 0
                            if (at == size) break
                            val n = p.server!!.writeStream(id, data, 0, minOf(data.size, size - at), at + data.size >= size)
                            if (n <= 0) break
                            written[id] = at + n
                        }
                    }
                }

                fun readAll(id: Long) {
                    while (true) {
                        val n = p.client.readStream(id, buf, 0, buf.size)
                        if (n <= 0) break
                        read[id] = (read[id] ?: 0) + n
                    }
                }
                val waiting = ids.take(2)
                assertTrue(
                    p.runUntil(60.seconds) {
                        serve(waiting)
                        waiting.all { p.client.streams.highestReceived(it) == streamWindow.toLong() }
                    },
                    "loss $loss: each unread stream fills its own window",
                )
                assertTrue(
                    p.runUntil(60.seconds) {
                        serve(ids)
                        readAll(ids[2])
                        read[ids[2]] == size
                    },
                    "loss $loss: the third stream read ${read[ids[2]]} of $size",
                )
                assertTrue(
                    p.runUntil(60.seconds) {
                        serve(ids)
                        for (id in waiting) readAll(id)
                        waiting.all { read[it] == size }
                    },
                    "loss $loss: $read",
                )
                assertNull(p.client.streams.invariantViolationForTest())
            }
        }
    }
}
