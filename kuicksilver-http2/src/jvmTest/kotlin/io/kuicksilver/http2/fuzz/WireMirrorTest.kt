// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.fuzz

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.core.H2ConnectionCore
import io.kuicksilver.http2.core.Role
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameDecoder
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.hpack.HpackEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The oracle of the stateful fuzz targets ([WireMirror]) on the stream states of RFC 9113 section 5.1, against a client
 * core: what is idle to the peer, and what a PUSH_PROMISE changes there. Section 5.1.1: "A PUSH_PROMISE frame will
 * transition the server-initiated stream identified by the Promised Stream ID field in the frame payload from "idle" to
 * "reserved (local)" or "reserved (remote)". When a stream transitions out of the "idle" state, all streams in the "idle"
 * state that might have been opened by the peer with a lower-valued stream identifier immediately transition to
 * "closed"" (section 6.6 agrees: the promised stream "MUST be a valid choice for the next stream sent by the sender").
 * So a push of stream 6 closes the server's streams 2 and 4: DATA there is answered with a stream error STREAM_CLOSED
 * (section 6.1), a RST_STREAM on a closed stream, which section 6.4 allows ("MUST NOT be sent for a stream in the "idle"
 * state" only).
 */
class WireMirrorTest {
    private val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")

    /**
     * A core ([client] or server) and the mirror of its wire: the peer's bytes go to both, the core's output to the mirror
     * (a server core takes the client preface first, which the mirror does not see, as in the fuzz targets).
     */
    private class Wire(
        client: Boolean = true,
    ) {
        val settings = Mode.settings(0)
        val core = H2ConnectionCore(if (client) Role.CLIENT else Role.SERVER, settings, 0)
        val mirror = WireMirror(client, settings)
        val hpack = HpackEncoder()
        private val dec = FrameDecoder(H2.MAX_MAX_FRAME_SIZE)
        private var prefaceLeft = if (client) H2.PREFACE.size else 0

        init {
            if (!client) core.receive(H2.PREFACE, 0, H2.PREFACE.size, 0)
        }

        /** Every frame the core wrote, in order. */
        val written = mutableListOf<Frame>()

        /** The peer's frames, to the mirror and the core. */
        fun server(vararg frames: ByteArray) {
            for (f in frames) {
                mirror.peer(f, 0, f.size)
                core.receive(f, 0, f.size, 0)
                mirror.afterReceive(core.isClosed)
            }
        }

        fun drain() {
            val out = ByteArray(4_096)
            while (true) {
                val k = core.poll(out, 0, 0)
                if (k == 0) return
                mirror.ours(out, 0, k)
                var p = minOf(prefaceLeft, k).also { prefaceLeft -= it }
                while (p < k) {
                    p += dec.feed(out, p, k - p)
                    dec.next()?.let { written += it }
                }
            }
        }

        /** The server's SETTINGS (not acknowledging ours: a push may still come, section 6.6), then one GET, read. */
        fun open(fields: List<Pair<String, String>>): Int {
            server(FrameEncoder.settings(IntArray(0), LongArray(0)))
            val id = core.openStream(fields, endStream = true)
            mirror.expect(id, fields)
            drain()
            return id
        }

        fun resets(): List<Frame.RstStream> = written.filterIsInstance<Frame.RstStream>()
    }

    @Test
    fun negative_dataOnAStreamThePushClosedIsResetAndThatResetIsNoResetOfAnIdleStream() {
        val w = Wire()
        val id = w.open(get)
        w.server(FrameEncoder.pushPromise(id, 6, w.hpack.encode(get), endHeaders = true))
        w.drain() // the push our SETTINGS do not allow yet: cancelled (a RST_STREAM on the reserved stream 6)
        w.server(FrameEncoder.data(2, ByteArray(0), 0, 0, endStream = false))
        w.drain() // threw "RST_STREAM on idle stream 2" while the mirror took only stream 6 out of the idle ones
        assertTrue(!w.core.isClosed, "a stream error, not a connection error")
        val want = listOf(6 to Http2ErrorCode.CANCEL.code, 2 to Http2ErrorCode.STREAM_CLOSED.code)
        assertEquals(want, w.resets().map { it.streamId to it.errorCode })
    }

    @Test
    fun negative_dataAboveThePromisedStreamIsStillOnAnIdleStream() {
        val w = Wire()
        val id = w.open(get)
        w.server(FrameEncoder.pushPromise(id, 6, w.hpack.encode(get), endHeaders = true))
        w.drain()
        // section 5.1: DATA on an idle stream is a connection error PROTOCOL_ERROR, never a reset there (section 6.4)
        w.server(FrameEncoder.data(8, ByteArray(0), 0, 0, endStream = false))
        w.drain()
        assertTrue(w.core.isClosed)
        assertEquals(listOf(6), w.resets().map { it.streamId })
        assertEquals(
            Http2ErrorCode.PROTOCOL_ERROR.code,
            w.written
                .filterIsInstance<Frame.GoAway>()
                .single()
                .errorCode,
        )
    }

    @Test
    fun negative_selfDependencyOnAStreamThePushClosedIsResetAndOnAnIdleOneEndsTheConnection() {
        // section 5.3.1 (RFC 7540, kept): a stream error PROTOCOL_ERROR; on stream 4, closed by the push, that is a reset
        val w = Wire()
        val id = w.open(get)
        w.server(FrameEncoder.pushPromise(id, 6, w.hpack.encode(get), endHeaders = true))
        w.drain()
        w.server(FrameEncoder.priority(4, 4))
        w.drain()
        assertTrue(!w.core.isClosed)
        assertEquals(listOf(6, 4), w.resets().map { it.streamId })
        // on stream 10, idle, a reset is not allowed (section 6.4): a connection error instead (section 5.4.1)
        w.server(FrameEncoder.priority(10, 10))
        w.drain()
        assertTrue(w.core.isClosed)
        assertEquals(listOf(6, 4), w.resets().map { it.streamId })
    }

    @Test
    fun negative_framesOnAStreamThePushClosedGetNoWindowUpdateAndAtMostOneReset() {
        // section 5.1, "closed": "An endpoint MUST NOT send frames other than PRIORITY on a closed stream"; the reset that
        // answers a frame there (sections 5.4.2, 6.1) is sent once, and DATA there credits the connection only
        val w = Wire()
        val id = w.open(get)
        w.server(FrameEncoder.pushPromise(id, 6, w.hpack.encode(get), endHeaders = true))
        w.drain()
        val body = ByteArray(1_000)
        w.server(
            FrameEncoder.data(2, body, 0, body.size, endStream = false),
            FrameEncoder.windowUpdate(2, 100),
            FrameEncoder.rstStream(2, Http2ErrorCode.CANCEL.code),
            FrameEncoder.data(2, body, 0, body.size, endStream = true),
        )
        w.drain()
        assertTrue(!w.core.isClosed)
        assertEquals(1, w.resets().count { it.streamId == 2 })
        assertEquals(emptyList(), w.written.filterIsInstance<Frame.WindowUpdate>().filter { it.streamId == 2 || it.streamId == 4 })
    }

    @Test
    fun negative_mirrorStillRejectsOurResetOrWindowUpdateOnAnIdleStreamOfThePeer() {
        // the oracle itself: above the promised stream the server's streams stay idle
        for (frame in listOf(FrameEncoder.rstStream(8, Http2ErrorCode.CANCEL.code), FrameEncoder.windowUpdate(8, 1))) {
            val w = Wire()
            val id = w.open(get)
            w.server(FrameEncoder.pushPromise(id, 6, w.hpack.encode(get), endHeaders = true))
            w.drain()
            val e = assertFailsWith<IllegalStateException> { w.mirror.ours(frame, 0, frame.size) }
            assertTrue("idle stream 8" in e.message.orEmpty(), e.message)
        }
    }

    /** A client wire after the server promised stream 6 on our GET: the server's streams 2 and 4 are closed, unused. */
    private fun pushed(): Wire =
        Wire().also { w ->
            val id = w.open(get)
            w.server(FrameEncoder.pushPromise(id, 6, w.hpack.encode(get), endHeaders = true))
            w.drain()
        }

    @Test
    fun negative_mirrorRejectsOurWindowUpdateOnAStreamThePeerNeverUsed() {
        // below the promised stream the server's streams are closed, never used: no WINDOW_UPDATE there (section 5.1)
        val w = pushed()
        val frame = FrameEncoder.windowUpdate(4, 1)
        val e = assertFailsWith<IllegalStateException> { w.mirror.ours(frame, 0, frame.size) }
        assertTrue("stream 4, which the peer never used" in e.message.orEmpty(), e.message)
    }

    @Test
    fun negative_mirrorAcceptsOurResetOnAStreamThePeerNeverUsedOnlyAfterAFrameOfThePeersThere() {
        // section 5.1, "closed": a reset there answers a frame of the peer's (a stream error, section 6.1); unprompted it
        // is a frame on a closed stream that is not PRIORITY
        val w = pushed()
        val rst = FrameEncoder.rstStream(4, Http2ErrorCode.STREAM_CLOSED.code)
        val e = assertFailsWith<IllegalStateException> { w.mirror.ours(rst, 0, rst.size) }
        assertTrue("stream 4, which the peer never used nor sent a frame on" in e.message.orEmpty(), e.message)
        // the server's DATA on 4: the core answers it with STREAM_CLOSED, which the mirror takes
        val w2 = pushed()
        w2.server(FrameEncoder.data(4, ByteArray(0), 0, 0, endStream = false))
        w2.drain()
        assertEquals(listOf(6, 4), w2.resets().map { it.streamId })
    }

    @Test
    fun negative_serverMirrorTreatsTheClientsSkippedStreamsAsClosed() {
        // a client that opens stream 5 first closes 1 and 3 (section 5.1.1: "an endpoint may skip a stream identifier,
        // with the effect being that the skipped stream is immediately closed")
        fun opened(): Wire =
            Wire(client = false).also { w ->
                w.server(FrameEncoder.settings(IntArray(0), LongArray(0)), FrameEncoder.settingsAck())
                w.server(FrameEncoder.headers(5, w.hpack.encode(get), endStream = true, endHeaders = true))
                w.drain()
                assertTrue(!w.core.isClosed)
            }
        val w = opened()
        val update = FrameEncoder.windowUpdate(3, 1)
        val e = assertFailsWith<IllegalStateException> { w.mirror.ours(update, 0, update.size) }
        assertTrue("stream 3, which the peer never used" in e.message.orEmpty(), e.message)
        val rst = FrameEncoder.rstStream(3, Http2ErrorCode.STREAM_CLOSED.code)
        val e2 = assertFailsWith<IllegalStateException> { opened().mirror.ours(rst, 0, rst.size) }
        assertTrue("stream 3, which the peer never used nor sent a frame on" in e2.message.orEmpty(), e2.message)
        // the client's DATA on 3, closed: the server core resets it (sections 5.1, 6.1) and the mirror takes that reset;
        // on 7, idle, the same DATA is a connection error without a reset (section 6.4)
        val w3 = opened()
        w3.server(FrameEncoder.data(3, ByteArray(0), 0, 0, endStream = false))
        w3.drain()
        assertTrue(!w3.core.isClosed)
        assertEquals(listOf(3 to Http2ErrorCode.STREAM_CLOSED.code), w3.resets().map { it.streamId to it.errorCode })
        w3.server(FrameEncoder.data(7, ByteArray(0), 0, 0, endStream = false))
        w3.drain()
        assertTrue(w3.core.isClosed)
        assertEquals(listOf(3), w3.resets().map { it.streamId })
    }
}
