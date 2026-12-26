// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.SettingId
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * RFC 9113 section 5.1.2: "Endpoints MUST NOT exceed the limit set by their peer", also when the peer lowers
 * SETTINGS_MAX_CONCURRENT_STREAMS while requests are queued: what is written after our acknowledgement counts against the
 * new value (section 6.5.3).
 */
class LoweredStreamLimitTest {
    private val post = GET.drop(1) + (":method" to "POST")

    private fun limits(vararg v: Long) = FrameEncoder.settings(IntArray(v.size) { SettingId.MAX_CONCURRENT_STREAMS }, v)

    private fun client(limit: Long) =
        RawH2Peer(Role.CLIENT).also {
            it.handshake(limits(limit))
            it.events()
        }

    private fun List<Frame>.names() =
        mapNotNull {
            when (it) {
                is Frame.Headers -> "H${it.streamId}"
                is Frame.Data -> "D${it.streamId}"
                is Frame.RstStream -> "R${it.streamId}"
                is Frame.Settings -> if (it.ack) "ACK" else null
                else -> null
            }
        }

    /** The newest requests go, as not processed and without a frame; what is left fits, and nothing of them stays. */
    @Test
    fun negative_queuedRequestsAboveALoweredLimitAreNotSent() {
        for (limit in 0L..3L) {
            val c = client(3)
            val window = c.core.connSendWindow
            val ids = List(3) { i -> c.core.openStream(post + ("x-n" to "queued-$i"), endStream = false) }
            for (id in ids) assertEquals(1_000, c.core.sendData(id, ByteArray(1_000), 0, 1_000, endStream = true))
            c.send(limits(limit))
            val kept = ids.take(limit.toInt())
            val dropped = c.events().filterIsInstance<H2Event.StreamReset>()
            assertEquals(ids.drop(limit.toInt()).reversed(), dropped.map { it.streamId }, "limit $limit")
            assertTrue(dropped.all { it.code == Http2ErrorCode.REFUSED_STREAM && it.notProcessed && !it.byPeer })
            for (d in dropped) c.core.release(d.streamId)
            val sent = c.read()
            assertEquals(listOf("ACK") + kept.map { "H$it" } + kept.map { "D$it" }, sent.names(), "limit $limit")
            assertEquals(window - 1_000 * kept.size, c.core.connSendWindow, "the connection window of the dropped DATA is back")
            assertEquals(kept.size, c.core.localOpen)
            assertFailsWith<H2StreamLimit> { c.core.openStream(GET, endStream = true) }

            // the limit goes up again: the next request has a higher identifier, and the peer reads its fields and those of
            // the requests before it (no table entry of a field section that was never sent)
            for (f in sent.filterIsInstance<Frame.Headers>()) {
                assertEquals("queued-${ids.indexOf(f.streamId)}", c.decodeBlock(f.fragment).last().second)
            }
            c.send(limits(100))
            c.events()
            for (n in listOf("queued-2", "queued-1", "queued-2")) {
                val id = c.core.openStream(post + ("x-n" to n), endStream = true)
                assertTrue(id > ids.last())
                val head = c.read().only<Frame.Headers>()
                assertEquals(id, head.streamId)
                assertEquals(n, c.decodeBlock(head.fragment).last().second)
            }
        }
    }

    /** What the peer knows runs on: DATA and trailers of a stream on the wire, and a field section written in part. */
    @Test
    fun aStreamOnTheWireIsNotTouched() {
        val c = client(3)
        val a = c.core.openStream(post, endStream = false)
        val b = c.core.openStream(post, endStream = false)
        c.read()
        assertEquals(10, c.core.sendData(a, ByteArray(10), 0, 10, endStream = false))
        c.core.sendHeaders(b, listOf("x-sum" to "1"), endStream = true)
        c.send(limits(0))
        assertEquals(listOf("ACK", "H$b", "D$a"), c.read().names())
        assertTrue(c.events().none { it is H2Event.StreamReset })
        c.core.sendHeaders(a, listOf("x-sum" to "1"), endStream = true)
        assertEquals(listOf("H$a"), c.read().names())

        val p = client(3)
        val head = p.core.openStream(post + ("x-long" to "v".repeat(200)), endStream = true)
        val next = p.core.openStream(post, endStream = true)
        p.read(20) // a short write: the rest of this frame goes first (section 4.3)
        p.send(limits(1))
        assertEquals(listOf("H$head", "ACK"), p.read().names())
        assertEquals(listOf(next), p.events().filterIsInstance<H2Event.StreamReset>().map { it.streamId })
    }

    /** Only the last value of a SETTINGS frame counts (section 6.5.3), and one that is not below the open streams drops nothing. */
    @Test
    fun onlyTheValueInForceCounts() {
        val c = client(3)
        repeat(3) { c.core.openStream(GET, endStream = true) }
        c.send(limits(0, 3))
        assertEquals(listOf("ACK", "H1", "H3", "H5"), c.read().names())
        assertTrue(c.events().none { it is H2Event.StreamReset })
    }

    /** A request that was given up before the limit came down takes no part: the one that is still wanted goes. */
    @Test
    fun aCancelledRequestHoldsNoPlace() {
        val c = client(3)
        val gone = c.core.openStream(GET, endStream = true)
        val wanted = c.core.openStream(GET, endStream = true)
        c.core.reset(gone, Http2ErrorCode.CANCEL, c.now)
        c.core.release(gone)
        c.send(limits(1))
        assertEquals(listOf("ACK", "H$wanted"), c.read().names())
    }

    /**
     * RFC 9218 section 7.1: a client's PRIORITY_UPDATE "SHOULD provide a prioritized stream ID that refers to a stream in the
     * "open", "half-closed (local)", or "idle" state". Both signals queued for a request that is dropped before its HEADERS,
     * at a lowered limit or cancelled, go with it; those of the other requests stay, one behind it and one on the wire.
     */
    @Test
    fun negative_aDroppedRequestTakesItsPrioritySignalsAlong() {
        for (cancelled in listOf(false, true)) {
            val c = RawH2Peer(Role.CLIENT)
            val sent = c.core.openStream(GET, endStream = true)
            c.read()
            val kept = c.core.openStream(GET, endStream = true)
            val gone = c.core.openStream(GET, endStream = true)
            // before the server's SETTINGS a client sends both signals (RFC 9218 section 2.1.1)
            for (id in listOf(sent, gone, kept, gone)) assertTrue(c.core.priorityUpdate(id, "u=1", 1))
            assertEquals(8, c.core.controlQueued)
            if (cancelled) c.core.reset(gone, Http2ErrorCode.CANCEL, c.now) else c.send(limits(2))
            assertEquals(listOf(gone), c.events().filterIsInstance<H2Event.StreamReset>().map { it.streamId })
            val frames = c.read()
            assertEquals(listOf(sent, kept), frames.filterIsInstance<Frame.Priority>().map { it.streamId }, "cancelled $cancelled")
            val updates = frames.filterIsInstance<Frame.PriorityUpdate>()
            assertEquals(listOf(sent, kept), updates.map { it.prioritizedStreamId }, "cancelled $cancelled")
            assertEquals(listOf(kept), frames.filterIsInstance<Frame.Headers>().map { it.streamId })
        }
    }

    /**
     * Random requests, short writes, answers and limits up and down: once a limit is acknowledged no HEADERS opens a stream
     * above it, identifiers grow, every field section decodes to what was asked, and in the end every slot and the whole
     * connection window are back.
     */
    @Test
    fun negative_noStreamOpensAboveTheLimitInForce() {
        var droppedTotal = 0
        for (seed in 0 until 300) {
            val r = Random(seed)
            val c = client(4)
            val window = c.core.connSendWindow
            val announced = ArrayDeque<Long>()
            var limit = 4L
            var last = 0
            val asked = HashMap<Int, String>()
            val open = HashSet<Int>()
            val held = HashSet<Int>()
            var credit = 0

            fun take(max: Int) {
                for (f in c.read(max)) {
                    when (f) {
                        is Frame.Settings -> {
                            if (f.ack) limit = announced.removeFirst()
                        }

                        is Frame.Headers -> {
                            assertTrue(f.streamId > last, "seed $seed: ${f.streamId} after $last")
                            last = f.streamId
                            open += f.streamId
                            assertTrue(open.size <= limit, "seed $seed: $open open, limit $limit")
                            assertEquals(asked[f.streamId], c.decodeBlock(f.fragment).last().second, "seed $seed")
                        }

                        is Frame.Data -> {
                            credit += f.data.size
                        }

                        else -> {}
                    }
                }
                for (e in c.events()) {
                    if (e is H2Event.StreamReset && held.remove(e.streamId)) {
                        droppedTotal++
                        assertTrue(e.notProcessed && e.streamId !in open, "seed $seed")
                        c.core.release(e.streamId)
                    }
                }
            }

            fun answer(id: Int) {
                c.send(c.headers(id, OK, endStream = true))
                open -= id
                held -= id
                c.core.release(id)
            }
            repeat(150) {
                when (r.nextInt(6)) {
                    0, 1 -> {
                        try {
                            val value = "v${r.nextInt(6)}"
                            val id = c.core.openStream(post + ("x-n" to value), endStream = false)
                            asked[id] = value
                            held += id
                            c.core.sendData(id, ByteArray(5), 0, 5, endStream = true)
                        } catch (_: H2StreamLimit) {
                            // as many as the peer allows
                        }
                    }

                    2 -> {
                        val v = r.nextLong(0, 5)
                        announced += v
                        c.now += SECOND // no settings flood
                        c.send(limits(v))
                    }

                    3 -> {
                        take(r.nextInt(1, 40))
                    }

                    4 -> {
                        take(Int.MAX_VALUE)
                    }

                    5 -> {
                        open.randomOrNull(r)?.let { if (!c.core.hasQueued(it)) answer(it) }
                    }
                }
            }
            take(Int.MAX_VALUE)
            open.toList().forEach(::answer)
            take(Int.MAX_VALUE)
            assertEquals(0, c.core.localOpen, "seed $seed")
            assertEquals(window - credit, c.core.connSendWindow, "seed $seed")
        }
        assertTrue(droppedTotal > 100, "the case is reached: $droppedTotal")
    }
}
