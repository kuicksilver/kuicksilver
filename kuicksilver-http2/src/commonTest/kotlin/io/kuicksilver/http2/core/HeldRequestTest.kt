// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.config.RateLimit
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.http2Settings
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * RFC 9113 section 5.1.2: only open and half-closed streams count toward the client's limit, so a request that keeps to it
 * is never refused because our handlers still run for streams that are over. It waits in the core, with what follows it,
 * and is reported when a handler returned: the handlers never pass SETTINGS_MAX_CONCURRENT_STREAMS.
 */
class HeldRequestTest {
    private val post = GET.drop(1) + (":method" to "POST")

    private fun server(
        limit: Long,
        glitches: RateLimit? = null,
    ) = RawH2Peer(
        Role.SERVER,
        http2Settings {
            maxConcurrentStreams = limit
            if (glitches != null) floodLimits { this.glitches = glitches }
        },
    ).also {
        it.handshake()
        it.events()
    }

    private fun List<H2Event>.opened() = filterIsInstance<H2Event.HeadersReceived>().filter { it.opening }.map { it.streamId }

    /** A server whose handler still runs for stream 1, which the client reset or which was answered to its end. */
    private fun full(
        limit: Long = 1,
        reset: Boolean = true,
    ): RawH2Peer {
        val s = server(limit)
        for (i in 0 until limit.toInt()) {
            val id = 1 + 2 * i
            s.send(s.headers(id, endStream = true))
            if (reset) s.send(FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code)) else s.core.sendHeaders(id, OK, endStream = true)
        }
        s.read()
        assertEquals(limit.toInt(), s.events().opened().size)
        return s
    }

    @Test
    fun aRequestWithinTheClientsLimitWaitsForAHandlerToReturn() {
        for (reset in listOf(true, false)) {
            val s = full(reset = reset)
            s.send(s.headers(3, endStream = true))
            assertEquals(emptyList(), s.events(), "its handler would be one too many")
            s.core.release(1)
            assertEquals(listOf(3), s.events().opened())
            s.core.sendHeaders(3, OK, endStream = true)
            s.core.release(3)
            s.read()
            assertEquals(emptyList(), s.resets())
            assertEquals(0, s.core.glitchesTaken)
            assertEquals(0, s.core.activeStreams)
        }
    }

    /** Requests wait in the order they came, one for each handler that returns. */
    @Test
    fun negative_heldRequestsStartInOrderOnePerHandlerThatReturns() {
        val s = full(limit = 3)
        for (id in listOf(7, 9, 11)) s.send(s.headers(id, endStream = true))
        assertEquals(emptyList(), s.events())
        s.core.release(3)
        assertEquals(listOf(7), s.events().opened())
        s.core.release(3) // again: nothing
        assertEquals(emptyList(), s.events())
        s.core.release(1)
        s.core.release(5)
        assertEquals(listOf(9, 11), s.events().opened())
        // open for the client now: three, its limit; a fourth is its error
        s.send(s.headers(13, endStream = true))
        s.assertStreamError(13, Http2ErrorCode.REFUSED_STREAM)
        assertEquals(1, s.core.glitchesTaken)
    }

    /** What came for a held request, content, trailers, priority, comes out behind it as it would have at once. */
    @Test
    fun aHeldRequestLosesNothing() {
        val s = full(limit = 4)
        val content = ByteArray(20_000) { (it * 7).toByte() }

        fun data(
            id: Int,
            from: Int,
            to: Int,
            end: Boolean,
        ) = FrameEncoder.data(id, content, from, to - from, end)
        s.send(s.headers(9, post, endStream = false), data(9, 0, 1, false), data(9, 1, 3, false))
        s.send(FrameEncoder.priorityUpdate(9, "u=5"), FrameEncoder.priorityUpdate(9, "u=1, i"))
        s.send(data(9, 3, 16_000, false), data(9, 16_000, 20_000, true))
        s.send(s.headers(11, post, endStream = false), data(11, 0, 5, false), s.headers(11, listOf("x-sum" to "1"), endStream = true))
        s.send(s.headers(13, post, endStream = false), data(13, 0, 0, true)) // ended by an empty DATA frame
        s.send(s.headers(15, post, endStream = false), data(15, 0, 10, false)) // still being sent
        assertEquals(emptyList(), s.events())
        for (id in listOf(1, 3, 5, 7)) s.core.release(id)
        s.send(data(15, 10, 20, true))
        val ev = s.events()
        assertEquals(listOf(9, 11, 13, 15), ev.opened())
        assertEquals("u=1, i", ev.filterIsInstance<H2Event.HeadersReceived>().first { it.streamId == 9 }.priorityUpdate)

        fun of(id: Int) = ev.filter { (it is H2Event.HeadersReceived && it.streamId == id) || (it is H2Event.Data && it.streamId == id) }

        fun bytes(id: Int) = ev.filterIsInstance<H2Event.Data>().filter { it.streamId == id }.fold(ByteArray(0)) { all, d -> all + d.data }

        fun ends(id: Int) = of(id).map { (it as? H2Event.Data)?.endStream ?: (it as H2Event.HeadersReceived).endStream }
        assertContentEquals(content, bytes(9))
        assertContentEquals(content.copyOf(5), bytes(11))
        assertContentEquals(ByteArray(0), bytes(13))
        assertContentEquals(content.copyOf(20), bytes(15))
        for (id in listOf(9, 11, 13, 15)) {
            assertEquals(id, (of(id).first() as H2Event.HeadersReceived).streamId)
            assertEquals(ends(id).size - 1, ends(id).indexOf(true), "stream $id: the end comes last and once: ${ends(id)}")
        }
        val trailers = of(11).last() as H2Event.HeadersReceived
        assertEquals(listOf("x-sum" to "1"), trailers.fields)
        assertEquals(false, trailers.opening)
        // its content is credited as it is read, like any other's
        s.core.consumed(9, content.size.toLong(), s.now)
        assertEquals(
            0L,
            s.core.streams
                .getValue(9)
                .unconsumed,
        )
    }

    /** A held request that ends before its turn, by the client's reset, its error or the connection's end, was never there. */
    @Test
    fun negative_aHeldRequestThatEndsFirstNeverStarts() {
        val s = full()
        s.send(s.headers(3, post, endStream = false), s.data(3, 10_000), s.data(3, 10_000))
        s.send(FrameEncoder.rstStream(3, Http2ErrorCode.CANCEL.code))
        assertEquals(1, s.core.activeStreams, "nothing of it is kept")
        s.send(s.headers(5, post, endStream = false), FrameEncoder.windowUpdate(5, 0)) // a stream error of the client's
        s.assertStreamError(5, Http2ErrorCode.PROTOCOL_ERROR)
        s.core.release(1)
        assertEquals(emptyList(), s.events())
        assertEquals(0, s.core.activeStreams)
        // the content of the dropped one went back to the connection window: a whole window can follow
        s.send(s.headers(7, post, endStream = false))
        assertEquals(20_000L, s.core.connRecv.consumed)
        assertEquals(listOf(7), s.events().opened())
        // and the connection's end reports only the streams the driver knows
        val c = full()
        c.send(c.headers(3, endStream = true))
        c.core.goAway(Http2ErrorCode.INTERNAL_ERROR, ByteArray(0), graceful = false, now = c.now)
        assertEquals(listOf("Closed"), c.events().map { it::class.simpleName })
        c.core.release(1)
        assertEquals(emptyList(), c.events())
    }

    /** A graceful end serves the requests taken, held ones too: they are below the last stream our GOAWAY names. */
    @Test
    fun heldRequestsAreServedBeforeAGracefulEnd() {
        val s = full()
        s.send(s.headers(3, endStream = true))
        s.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = false, now = s.now)
        s.read()
        assertEquals(3, s.goAway()?.lastStreamId)
        s.core.release(1)
        assertEquals(listOf(3), s.events().opened())
        assertEquals(false, s.core.isClosed)
        s.core.sendHeaders(3, OK, endStream = true)
        s.core.release(3)
        s.read()
        assertTrue(s.core.isClosed)
    }

    /** What waits is bounded: at most as many streams as the limit on top of the running ones, and 4 x the limit in a row. */
    @Test
    fun negative_requestsHeldInARowAreBounded() {
        val s = full(limit = 10)
        var id = 21
        for (i in 0 until 10) {
            s.send(s.headers(id, endStream = false))
            id += 2
        }
        assertEquals(20, s.core.activeStreams)
        s.send(s.headers(id, endStream = false)) // the client's 11th open at once
        s.assertStreamError(id, Http2ErrorCode.REFUSED_STREAM)
        assertEquals(20, s.core.activeStreams)
        for (k in 21 until id step 2) s.send(FrameEncoder.rstStream(k, Http2ErrorCode.CANCEL.code))
        assertEquals(10, s.core.activeStreams)
        // opened and reset over and over while no handler returns
        var inARow = 11
        while (!s.core.isClosed && inARow < 1_000) {
            id += 2
            inARow++
            s.send(s.headers(id, endStream = false), FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code))
            assertTrue(s.core.activeStreams <= 20)
        }
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        assertEquals(41, inARow)
        assertEquals(10, s.allEvents.opened().size, "none of them started")
    }

    /** A limit of 0 (section 5.1.2: a server that wants no streams for now) refuses, it does not hold. */
    @Test
    fun negative_aLimitOfZeroRefuses() {
        val s = server(0)
        s.send(s.headers(1, endStream = true))
        s.assertStreamError(1, Http2ErrorCode.REFUSED_STREAM)
        assertEquals(emptyList(), s.events())
    }

    /**
     * A client that keeps to its limit, against handlers that return at any time, in any order of frames: none of its
     * requests is refused, the handlers never pass the limit, and every request the client did not reset starts once.
     */
    @Test
    fun negative_aClientWithinItsLimitIsNeverRefused() {
        for (seed in 0 until 300) {
            val r = Random(seed)
            val limit = r.nextInt(1, 5)
            val s = server(limit.toLong())
            var next = 1
            val open = mutableSetOf<Int>() // the client's view
            val sending = mutableSetOf<Int>()
            val opened = mutableSetOf<Int>()
            val reset = mutableSetOf<Int>()
            val running = mutableSetOf<Int>()
            val started = mutableListOf<Int>()

            fun events() {
                for (e in s.events()) {
                    if (e is H2Event.HeadersReceived && e.opening) {
                        running += e.streamId
                        started += e.streamId
                    }
                    if (e is H2Event.StreamReset) assertTrue(e.streamId in started, "seed $seed: a reset of a request never reported")
                }
                assertTrue(running.size <= limit, "seed $seed: $running run, limit $limit")
            }

            fun read() {
                for (f in s.read()) {
                    val end = (f as? io.kuicksilver.http2.frame.Frame.Headers)?.endStream == true
                    if (end && f.streamId !in sending) open -= f.streamId
                    if (f is io.kuicksilver.http2.frame.Frame.RstStream) {
                        assertEquals(Http2ErrorCode.NO_ERROR.code, f.errorCode, "seed $seed: stream ${f.streamId}")
                        open -= f.streamId
                        sending -= f.streamId
                    }
                }
            }

            fun finish(id: Int) {
                if (id !in reset) s.core.sendHeaders(id, OK, endStream = true)
                s.core.release(id)
                running -= id
            }
            repeat(150) {
                when (r.nextInt(6)) {
                    0, 1 -> {
                        if (open.size < limit) {
                            val end = r.nextBoolean()
                            s.send(s.headers(next, if (end) GET else post, endStream = end))
                            opened += next
                            open += next
                            if (!end) sending += next
                            next += 2
                        }
                    }

                    2 -> {
                        sending.randomOrNull(r)?.let { id ->
                            val end = r.nextBoolean()
                            s.send(s.data(id, r.nextInt(0, 50) + 1, end))
                            if (end) sending -= id
                        }
                    }

                    3 -> {
                        // not over and over while no handler returns: that is bounded (negative_requestsHeldInARowAreBounded)
                        open.randomOrNull(r)?.takeIf { s.core.refusedInARow < 3 * limit }?.let { id ->
                            s.send(FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code))
                            reset += id
                            open -= id
                            sending -= id
                        }
                    }

                    4 -> {
                        running.randomOrNull(r)?.let { finish(it) }
                    }

                    else -> {
                        read()
                    }
                }
                assertTrue(!s.core.isClosed, "seed $seed: ${s.goAway()?.debug?.decodeToString()}")
                events()
            }
            while (running.isNotEmpty()) {
                finish(running.first())
                events()
            }
            assertEquals(started.sorted(), started, "seed $seed: in the order they came")
            assertEquals(started.toSet().size, started.size, "seed $seed")
            assertEquals(emptySet(), opened - reset - started.toSet(), "seed $seed: never started")
            for (id in sending.toList()) s.send(s.data(id, 1, endStream = true))
            read()
            assertEquals(0, s.core.activeStreams, "seed $seed")
            assertEquals(0, s.core.peerOpen, "seed $seed")
            assertEquals(0, s.core.peerStreams, "seed $seed")
        }
    }
}
