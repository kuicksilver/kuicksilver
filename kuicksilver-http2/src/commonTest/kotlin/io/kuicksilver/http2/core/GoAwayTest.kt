// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.http2Settings
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class GoAwayTest {
    @Test
    fun streamsAboveLastIdReportedUnprocessed() {
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        val ids = (1..3).map { c.core.openStream(GET, endStream = true) }
        c.read()
        c.send(FrameEncoder.goAway(1, Http2ErrorCode.NO_ERROR.code, "bye".encodeToByteArray()))
        val ev = c.events()
        val g = ev.only<H2Event.GoAway>()
        assertEquals(1, g.lastStreamId)
        // section 6.8: 3 and 5 were not processed, so the engine may retry them on another connection
        val unprocessed = ev.filterIsInstance<H2Event.StreamReset>()
        assertEquals(listOf(3, 5), unprocessed.map { it.streamId })
        assertTrue(unprocessed.all { it.notProcessed && it.byPeer })
        ids.drop(1).forEach { c.core.release(it) }
        assertFailsWith<H2ConnectionUnusable> { c.core.openStream(GET, endStream = true) } // section 6.8: no new streams
        // stream 1 goes on to its end, then the connection is over
        c.send(c.headers(ids[0], OK, endStream = true))
        c.core.release(ids[0])
        val end = c.events()
        assertEquals(ids[0], end.only<H2Event.HeadersReceived>().streamId)
        assertEquals(Http2ErrorCode.NO_ERROR, end.only<H2Event.Closed>().code)
    }

    /**
     * RFC 9113 section 6.8: "Endpoints MUST NOT increase the value they send in the last stream identifier"; a GOAWAY that does
     * is a connection error of type PROTOCOL_ERROR (section 5.4.1), as in nghttp2 ("GOAWAY: invalid last_stream_id") and as
     * our HTTP/3 does (RFC 9114 section 5.2, H3_ID_ERROR). A repeat of the same value, or a lower one, stays legal.
     */
    @Test
    fun negative_goAwayRaisingTheLastStreamIdIsProtocolError() {
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        repeat(3) { c.core.openStream(GET, endStream = true) }
        c.read()
        c.send(FrameEncoder.goAway(5, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        c.send(FrameEncoder.goAway(5, Http2ErrorCode.NO_ERROR.code, ByteArray(0))) // the same again
        c.send(FrameEncoder.goAway(3, Http2ErrorCode.NO_ERROR.code, ByteArray(0))) // lower
        assertEquals(listOf(5, 5, 3), c.events().filterIsInstance<H2Event.GoAway>().map { it.lastStreamId })
        assertEquals(false, c.core.isClosed)
        c.send(FrameEncoder.goAway(5, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        c.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    /**
     * Section 6.8: the last stream identifier is "the highest-numbered stream identifier for which the sender of the GOAWAY
     * frame might have taken some action", a stream the receiver initiated, or 0: a server's GOAWAY naming an even (server)
     * stream is a connection error of type PROTOCOL_ERROR, as in nghttp2 (nghttp2_session_is_my_stream_id). A client's GOAWAY
     * is not checked for parity: Go's ClientConn.Shutdown sends its own next (odd) stream ID, and the value names pushes we
     * never make.
     */
    @Test
    fun negative_goAwayLastStreamIdOfTheWrongParityIsProtocolError() {
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        c.core.openStream(GET, endStream = true)
        c.read()
        c.send(FrameEncoder.goAway(2, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        c.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        // a Go client's shutdown (an odd ID) leaves the request it waits for to finish
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1, endStream = true))
        s.send(FrameEncoder.goAway(3, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        assertEquals(
            3,
            s
                .events()
                .filterIsInstance<H2Event.GoAway>()
                .single()
                .lastStreamId,
        )
        assertEquals(false, s.core.isClosed)
        s.send(FrameEncoder.goAway(5, Http2ErrorCode.NO_ERROR.code, ByteArray(0))) // but never raised
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        // 0 is accepted
        val zero = RawH2Peer(Role.CLIENT)
        zero.handshake()
        zero.send(FrameEncoder.goAway(0, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        assertEquals(0, zero.events().only<H2Event.GoAway>().lastStreamId)
        val odd = RawH2Peer(Role.CLIENT)
        odd.handshake()
        odd.send(FrameEncoder.goAway(H2.MAX_STREAM_ID, Http2ErrorCode.NO_ERROR.code, ByteArray(0))) // 2^31 - 1 is odd
        assertEquals(H2.MAX_STREAM_ID, odd.events().only<H2Event.GoAway>().lastStreamId)
    }

    @Test
    fun unprocessedStreamsAreReportedInTheOrderTheyWereOpened() {
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        // fifteen streams (1..29) answered and released, so the next ids (31, 33, 35) no longer fall into a hash table's
        // buckets in their numeric order
        repeat(15) {
            val id = c.core.openStream(GET, endStream = true)
            c.read() // the request goes out before its response can come (section 5.1: idle until then)
            c.send(c.headers(id, OK, endStream = true))
            c.core.release(id)
        }
        val ids = (1..3).map { c.core.openStream(GET, endStream = true) }
        assertEquals(listOf(31, 33, 35), ids)
        c.read()
        c.events()
        c.send(FrameEncoder.goAway(29, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        // the engine retries them on another connection in this order, so it is the order the requests were made in
        val unprocessed = c.events().filterIsInstance<H2Event.StreamReset>()
        assertEquals(ids, unprocessed.map { it.streamId })
    }

    /** A second graceful GOAWAY (the engine stops while an idle close is under way) keeps the first one's two steps. */
    @Test
    fun repeatedGracefulGoAwayKeepsTheTwoSteps() {
        val p = RawH2Peer(Role.SERVER)
        p.handshake()
        p.send(p.headers(1, endStream = true))
        p.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, now = p.now)
        p.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, now = p.now)
        p.read()
        assertEquals(listOf(H2.MAX_STREAM_ID), p.written.filterIsInstance<Frame.GoAway>().map { it.lastStreamId })
        // a request that crosses the first GOAWAY is still taken
        p.send(p.headers(3, endStream = true))
        val ping = p.written.filterIsInstance<Frame.Ping>().single { !it.ack }
        p.send(
            io.kuicksilver.http2.frame.FrameEncoder
                .ping(true, ping.payload),
        )
        p.read()
        assertEquals(listOf(H2.MAX_STREAM_ID, 3), p.written.filterIsInstance<Frame.GoAway>().map { it.lastStreamId })
    }

    @Test
    fun twoPhaseGoAwayFromServer() {
        val p = H2Pair()
        val first = p.client.openStream(GET, endStream = true)
        p.pump()
        p.server.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, now = p.now)
        // the first GOAWAY carries 2^31 - 1 and a PING follows; a request that crosses it is still accepted
        val out = ByteArray(1024)
        val n = p.server.poll(out, 0, p.now)
        val dec =
            io.kuicksilver.http2.frame
                .FrameDecoder()
        var at = 0
        val frames = mutableListOf<Frame>()
        while (at < n) {
            at += dec.feed(out, at, n - at)
            dec.next()?.let { frames += it }
        }
        assertEquals(H2.MAX_STREAM_ID, frames.filterIsInstance<Frame.GoAway>().single().lastStreamId)
        assertTrue(frames.any { it is Frame.Ping && !it.ack })
        // a request on the wire before the client read the GOAWAY
        val crossing = p.client.openStream(GET, endStream = true)
        val wire = ByteArray(1024)
        val m = p.client.poll(wire, 0, p.now)
        p.server.receive(wire, 0, m, p.now)
        // and one still in the client's queue when the GOAWAY and PING arrive: the PING answer goes out first (section
        // 6.7), so the second GOAWAY does not cover it
        val late = p.client.openStream(GET, endStream = true)
        p.client.receive(out, 0, n, p.now)
        p.pump()
        // the client answered the PING: the second GOAWAY names the last stream the server accepted
        assertEquals(listOf(first, crossing), p.serverGot<H2Event.HeadersReceived>().map { it.streamId })
        val goaways = p.clientGot<H2Event.GoAway>()
        assertEquals(listOf(H2.MAX_STREAM_ID, crossing), goaways.map { it.lastStreamId })
        // the late one is reported as not processed (retry-safe), never lost
        val r = p.clientGot<H2Event.StreamReset>().single()
        assertEquals(late, r.streamId)
        assertTrue(r.notProcessed)
        // the server finishes its streams, then the connection closes on both sides
        for (id in listOf(first, crossing)) {
            p.server.sendHeaders(id, OK, endStream = true)
            p.server.release(id)
        }
        p.pump()
        for (id in listOf(first, crossing, late)) p.client.release(id)
        p.pump()
        assertEquals(Http2ErrorCode.NO_ERROR, p.serverGot<H2Event.Closed>().single().code)
        assertEquals(2, p.clientGot<H2Event.HeadersReceived>().size)
        assertTrue(p.client.isClosed)
    }

    @Test
    fun gracefulGoAwayFinishesWithoutAPingAnswer() {
        // the client never answers the PING of a graceful GOAWAY: the final GOAWAY goes out at the deadline anyway
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1, endStream = false))
        s.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, now = 0)
        assertEquals(listOf(H2.MAX_STREAM_ID), s.read().filterIsInstance<Frame.GoAway>().map { it.lastStreamId })
        repeat(20) { s.core.ping(0) } // our own PINGs do not push the graceful one out
        assertEquals(10 * SECOND, s.core.nextTimeout())
        s.core.onTimeout(10 * SECOND)
        assertEquals(
            1,
            s
                .read()
                .filterIsInstance<Frame.GoAway>()
                .single()
                .lastStreamId,
        )
    }

    @Test
    fun negative_newStreamAfterGoAwayRefused() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1, endStream = false))
        s.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = false, now = 0)
        assertEquals(
            1,
            s
                .read()
                .filterIsInstance<Frame.GoAway>()
                .single()
                .lastStreamId,
        )
        s.events()
        // section 6.8: a stream above the last one is discarded, but its field block still feeds HPACK
        s.send(s.headers(3, GET + ("x-new" to "1"), endStream = true))
        assertEquals(emptyList(), s.events().filterIsInstance<H2Event.HeadersReceived>())
        s.send(s.data(1, 1)) // stream 1 still works
        assertEquals(1, s.events().only<H2Event.Data>().streamId)
        // and HPACK is in step: its trailers are one index, of the entry the discarded block put into the table
        val trailers = s.hpackOut.encode(listOf("x-new" to "1"))
        assertEquals(1, trailers.size)
        s.send(FrameEncoder.headers(1, trailers, endStream = true, endHeaders = true))
        val ended = s.events().only<H2Event.HeadersReceived>()
        assertEquals(1, ended.streamId)
        assertEquals(listOf("x-new" to "1"), ended.fields)
        s.send(s.data(3, 5)) // DATA of the discarded stream: dropped without a reset
        s.read()
        assertEquals(emptyList(), s.resets())
        // an error GOAWAY after the graceful one does not raise the last stream identifier (section 6.8)
        s.core.goAway(Http2ErrorCode.INTERNAL_ERROR, ByteArray(0), graceful = false, now = 0)
        assertEquals(listOf(1, 1), s.read().let { s.written.filterIsInstance<Frame.GoAway>().map { it.lastStreamId } })
        // a client that sent GOAWAY itself opens nothing more
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        c.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = false, now = 0)
        assertFailsWith<H2ConnectionUnusable> { c.core.openStream(GET, endStream = true) }
    }

    @Test
    fun goAwayWithAnErrorClosesAtOnce() {
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        val id = c.core.openStream(GET, endStream = false)
        c.core.sendData(id, ByteArray(10), 0, 10, endStream = false)
        c.core.goAway(Http2ErrorCode.INTERNAL_ERROR, "oops".encodeToByteArray(), graceful = false, now = 0)
        val out = c.read()
        assertEquals(Http2ErrorCode.INTERNAL_ERROR.code, out.filterIsInstance<Frame.GoAway>().single().errorCode)
        val ev = c.events()
        assertEquals(id, ev.only<H2Event.StreamReset>().streamId)
        assertEquals(Http2ErrorCode.INTERNAL_ERROR, ev.only<H2Event.Closed>().code)
    }

    /**
     * RFC 9113 section 6.8: "a receiver of a GOAWAY that has no more use for the connection SHOULD still send a GOAWAY frame
     * before terminating the connection": the peer's GOAWAY and our last stream end the connection with one of ours, behind
     * that stream's frames, whose last stream identifier tells the peer what was processed.
     */
    @Test
    fun aConnectionEndedByThePeersGoAwayAnswersWithOurs() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1))
        s.send(FrameEncoder.goAway(0, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        s.core.sendHeaders(1, OK, endStream = true)
        s.core.release(1) // the response is still queued
        assertEquals(false, s.core.isClosed)
        val out = s.read()
        assertTrue(s.core.isClosed)
        assertEquals(listOf("Headers", "GoAway"), out.map { it::class.simpleName })
        assertEquals(1, s.goAway()?.lastStreamId)
        assertEquals(Http2ErrorCode.NO_ERROR.code, s.goAway()?.errorCode)
        assertEquals(true, s.events().only<H2Event.Closed>().byPeer)
        s.core.assertWriterCanSleep()

        // with no stream left, as the GOAWAY arrives
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        c.send(FrameEncoder.goAway(0, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        assertEquals(listOf(0), c.read().filterIsInstance<Frame.GoAway>().map { it.lastStreamId })
        assertTrue(c.core.isClosed)
        c.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = false, now = c.now) // the driver's own close: one is enough
        assertEquals(emptyList(), c.read())
    }

    /**
     * Between the two steps of our graceful GOAWAY (2^31 - 1 first) the peer's own GOAWAY can end the connection: the second
     * step, with the real last stream, still goes out. A connection whose real one went out sends no other.
     */
    @Test
    fun thePeersGoAwayDuringOursStillGetsTheRealLastStream() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1))
        s.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, now = s.now)
        s.send(FrameEncoder.goAway(0, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        s.core.sendHeaders(1, OK, endStream = true)
        s.read()
        s.core.release(1)
        s.read()
        assertEquals(listOf(H2.MAX_STREAM_ID, 1), s.written.filterIsInstance<Frame.GoAway>().map { it.lastStreamId })
        assertTrue(s.core.isClosed)
        assertEquals(null, s.core.nextTimeout())

        val sent = RawH2Peer(Role.SERVER)
        sent.handshake()
        sent.send(sent.headers(1))
        sent.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = false, now = sent.now)
        sent.send(FrameEncoder.goAway(0, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        sent.core.sendHeaders(1, OK, endStream = true)
        sent.core.release(1)
        sent.read()
        assertEquals(listOf(1), sent.written.filterIsInstance<Frame.GoAway>().map { it.lastStreamId })
    }

    /** Our GOAWAY counts against the bound of the control queue here too: a peer that left it full gets ENHANCE_YOUR_CALM. */
    @Test
    fun negative_ourGoAwayAfterThePeersStaysWithinTheControlQueue() {
        val s = RawH2Peer(Role.SERVER, http2Settings { floodLimits { maxControlFramesQueued = 4 } })
        s.handshake()
        repeat(4) { s.send(FrameEncoder.settings(IntArray(0), LongArray(0))) }
        assertEquals(4, s.core.controlQueued)
        s.send(FrameEncoder.goAway(0, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        assertTrue(s.core.controlQueued <= 4)
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
    }
}
