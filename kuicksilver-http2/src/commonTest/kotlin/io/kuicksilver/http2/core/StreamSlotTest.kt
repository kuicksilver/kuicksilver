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
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * RFC 9113 section 5.1.2: "Endpoints MUST NOT exceed the limit set by their peer", where a stream counts while it is open or
 * half-closed for the peer, which sees our side end when our END_STREAM reaches it, not when it is queued: a request keeps
 * its slot until its last frame is written.
 */
class StreamSlotTest {
    private val post = GET.drop(1) + (":method" to "POST")

    private fun client(limit: Int = 1) =
        RawH2Peer(Role.CLIENT).also {
            it.handshake(FrameEncoder.settings(intArrayOf(SettingId.MAX_CONCURRENT_STREAMS), longArrayOf(limit.toLong())))
            it.events()
        }

    private fun RawH2Peer.assertFull() {
        assertFailsWith<H2StreamLimit> { core.openStream(GET, endStream = true) }
    }

    /** What our side wrote on streams, in order: HEADERS, DATA, RST_STREAM and whether END_STREAM came with it. */
    private fun List<Frame>.streamFrames() =
        mapNotNull {
            when (it) {
                is Frame.Headers -> "H${it.streamId}${if (it.endStream) "." else ""}"
                is Frame.Data -> "D${it.streamId}${if (it.endStream) "." else ""}"
                is Frame.RstStream -> "R${it.streamId}"
                else -> null
            }
        }

    /** The response came whole while the request's last frame waits: the next request goes behind that frame. */
    @Test
    fun aRequestKeepsItsSlotUntilItsLastFrameIsWritten() {
        val ends =
            listOf<Pair<String, RawH2Peer.(Int) -> Unit>>(
                "D1." to { id -> assertEquals(10, core.sendData(id, ByteArray(10), 0, 10, endStream = true)) },
                "D1." to { id -> assertTrue(core.endStream(id)) },
                "H1." to { id -> core.sendHeaders(id, listOf("x-sum" to "1"), endStream = true) },
            )
        for ((last, end) in ends) {
            for (responseFirst in listOf(true, false)) {
                for (released in listOf(true, false)) {
                    val c = client()
                    val id = c.core.openStream(post, endStream = false)
                    c.read()
                    if (!responseFirst) end(c, id)
                    c.send(c.headers(id, OK, endStream = true))
                    if (responseFirst) end(c, id)
                    val what = "$last, response first $responseFirst, released $released"
                    c.assertFull()
                    if (released) c.core.release(id)
                    c.assertFull()
                    assertEquals(listOf(last), c.read().streamFrames(), what)
                    assertEquals(3, c.core.openStream(GET, endStream = true), what) // the slot is free again, released or not
                    c.assertFull()
                    assertEquals(listOf("H3."), c.read().streamFrames(), what)
                }
            }
        }
    }

    /** A last frame that is never written frees the slot when it is dropped: the peer's reset, or ours. */
    @Test
    fun aDroppedLastFrameFreesTheSlot() {
        for (released in listOf(true, false)) {
            val c = client()
            val id = c.core.openStream(post, endStream = false)
            c.read()
            c.core.sendData(id, ByteArray(10), 0, 10, endStream = true)
            c.send(c.headers(id, OK, endStream = true))
            if (released) c.core.release(id)
            c.assertFull()
            c.send(FrameEncoder.rstStream(id, Http2ErrorCode.NO_ERROR.code)) // section 8.1: the server needs no more of it
            c.core.openStream(GET, endStream = true)
            assertEquals(listOf("H3."), c.read().streamFrames())
        }
        // cancelled with a frame queued: the RST_STREAM goes ahead of the next request's HEADERS
        val c = client()
        val id = c.core.openStream(post, endStream = false)
        c.read()
        c.core.sendData(id, ByteArray(10), 0, 10, endStream = true)
        c.core.reset(id, Http2ErrorCode.CANCEL, c.now)
        c.core.openStream(GET, endStream = true)
        assertEquals(listOf("R1", "H3."), c.read().streamFrames())
        // cancelled before its HEADERS went out: the peer never saw it
        val u = client()
        u.core.reset(u.core.openStream(post, endStream = false), Http2ErrorCode.CANCEL, u.now)
        u.core.openStream(GET, endStream = true)
        assertEquals(listOf("H3."), u.read().streamFrames())
    }

    /** The driver, which counts the streams it released as gone, hears when the slot of one that was still being sent is free. */
    @Test
    fun theDriverHearsWhenTheSlotOfAReleasedStreamIsFree() {
        val c = client()
        val id = c.core.openStream(post, endStream = false)
        c.read()
        c.send(c.headers(id, OK, endStream = true))
        c.core.sendData(id, ByteArray(10), 0, 10, endStream = true)
        assertEquals(0, c.core.releasedOpen)
        c.core.release(id)
        c.core.release(id)
        assertEquals(1, c.core.releasedOpen)
        c.events()
        c.read()
        assertEquals(0, c.core.releasedOpen)
        assertEquals(1, c.events().count { it is H2Event.SlotFreed })
        // a stream done before its release tells nothing: its slot came back with the release
        val g = c.core.openStream(GET, endStream = true)
        c.read()
        c.send(c.headers(g, OK, endStream = true))
        c.core.release(g)
        assertEquals(0, c.core.releasedOpen)
        assertEquals(0, c.events().count { it is H2Event.SlotFreed })
        // the connection ends with such a stream: nothing is counted any more
        val e = c.core.openStream(post, endStream = false)
        c.read()
        c.send(c.headers(e, OK, endStream = true))
        c.core.endStream(e)
        c.core.release(e)
        assertEquals(1, c.core.releasedOpen)
        c.core.goAway(Http2ErrorCode.INTERNAL_ERROR, ByteArray(0), graceful = false, now = c.now)
        assertEquals(0, c.core.releasedOpen)
        assertNull(c.events().lastOrNull { it is H2Event.SlotFreed })
    }

    /**
     * Random requests, responses, resets, releases and short writes: counted as the peer does, from the frames in the order
     * they are written, the open streams never pass its limit, and every slot comes back.
     */
    @Test
    fun negative_thePeersLimitHoldsInItsOwnCount() {
        for (seed in 0 until 300) {
            val r = Random(seed)
            val limit = r.nextInt(1, 4)
            val c = client(limit)
            val ours = mutableSetOf<Int>() // not released
            val sending = mutableSetOf<Int>()
            val open = mutableSetOf<Int>() // the peer's view
            val peerEnded = mutableSetOf<Int>()
            val weEnded = mutableSetOf<Int>()

            fun closeIfDone(id: Int) {
                if (id in peerEnded && id in weEnded) open -= id
            }

            fun read(max: Int) {
                for (f in c.read(max)) {
                    when (f) {
                        is Frame.Headers -> {
                            if (f.streamId !in weEnded && f.streamId !in peerEnded) open += f.streamId
                            if (f.endStream) weEnded += f.streamId
                            assertTrue(open.size <= limit, "seed $seed: $open open for the peer, limit $limit")
                            closeIfDone(f.streamId)
                        }

                        is Frame.Data -> {
                            if (f.endStream) weEnded += f.streamId
                            closeIfDone(f.streamId)
                        }

                        is Frame.RstStream -> {
                            open -= f.streamId
                        }

                        else -> {}
                    }
                }
            }
            repeat(200) {
                when (r.nextInt(9)) {
                    0, 1 -> {
                        val end = r.nextBoolean()
                        try {
                            val id = c.core.openStream(if (end) GET else post, endStream = end)
                            ours += id
                            if (!end) sending += id
                        } catch (_: H2StreamLimit) {
                            // as many as the peer allows
                        }
                    }

                    2 -> {
                        sending.randomOrNull(r)?.let { id ->
                            when (r.nextInt(3)) {
                                0 -> {
                                    val n = r.nextInt(1, 3_000)
                                    if (c.core.sendData(id, ByteArray(n), 0, n, endStream = true) == n) sending -= id
                                }

                                1 -> {
                                    if (c.core.endStream(id)) sending -= id
                                }

                                else -> {
                                    c.core.sendHeaders(id, listOf("x" to "y"), endStream = true)
                                    sending -= id
                                }
                            }
                        }
                    }

                    3, 4 -> {
                        // a whole response
                        open.filter { it !in peerEnded }.randomOrNull(r)?.let { id ->
                            c.send(c.headers(id, OK, endStream = true))
                            peerEnded += id
                            closeIfDone(id)
                        }
                    }

                    5 -> {
                        open.randomOrNull(r)?.let { id ->
                            c.send(FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code))
                            peerEnded += id
                            sending -= id
                            open -= id
                        }
                    }

                    6 -> {
                        ours.randomOrNull(r)?.let { id ->
                            // as the runtime does: a stream not finished both ways is reset, then released
                            if (id in sending || id !in peerEnded) c.core.reset(id, Http2ErrorCode.CANCEL, c.now)
                            c.core.release(id)
                            sending -= id
                            ours -= id
                        }
                    }

                    7 -> {
                        read(r.nextInt(1, 200))
                    }

                    else -> {
                        read(Int.MAX_VALUE)
                    }
                }
                assertTrue(!c.core.isClosed, "seed $seed: ${c.goAway()?.debug?.decodeToString()}")
            }
            for (id in ours) {
                c.core.reset(id, Http2ErrorCode.CANCEL, c.now)
                c.core.release(id)
            }
            read(Int.MAX_VALUE)
            assertEquals(0, c.core.activeStreams, "seed $seed")
            assertEquals(0, c.core.localOpen, "seed $seed")
            assertEquals(0, c.core.releasedOpen, "seed $seed")
        }
    }
}
