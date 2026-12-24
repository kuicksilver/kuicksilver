// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.FrameFlags
import io.kuicksilver.http2.frame.FrameType
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.http2Settings
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class StreamStateTest {
    @Test
    fun requestResponseWalksTheStatesOfSection51() {
        val p = H2Pair()
        val id = p.client.openStream(GET, endStream = false) // idle -> open
        assertEquals(1, id)
        assertEquals(1, p.client.sendData(id, byteArrayOf(7), 0, 1, endStream = true)) // open -> half-closed (local)
        p.pump()
        val req = p.serverGot<H2Event.HeadersReceived>().single()
        assertEquals(GET, req.fields)
        assertEquals(false, req.endStream)
        val body = p.serverGot<H2Event.Data>().single()
        assertTrue(body.endStream) // server: open -> half-closed (remote)
        p.server.sendHeaders(id, OK, endStream = false)
        assertEquals(2, p.server.sendData(id, "hi".encodeToByteArray(), 0, 2, endStream = true)) // half-closed (remote) -> closed
        p.pump()
        val resp = p.clientGot<H2Event.HeadersReceived>().single()
        assertEquals(OK, resp.fields)
        val d = p.clientGot<H2Event.Data>().single()
        assertContentEquals("hi".encodeToByteArray(), d.data)
        assertTrue(d.endStream) // client: half-closed (local) -> closed
        assertEquals(1, p.client.activeStreams) // until the driver is done with it
        p.client.release(id)
        assertEquals(0, p.client.activeStreams)
        assertEquals(1, p.server.activeStreams) // its handler still runs
        p.server.release(id)
        assertEquals(0, p.server.activeStreams)
        assertEquals(3, p.client.openStream(GET, endStream = true)) // the next client identifier
    }

    /**
     * RFC 9113 section 8.1: a server MAY ask the client to stop sending a request with RST_STREAM NO_ERROR after a complete
     * response. Once the handler is done (release) with the request still open, the core does so after the response's
     * last frame (as Go's server.go wroteFrame), so a client cannot keep a released stream busy with content nobody reads.
     */
    @Test
    fun releasedRequestStillSendingIsStoppedWithNoErrorAfterTheResponse() {
        val p = H2Pair()
        val id = p.client.openStream(GET + ("content-length" to "100"), endStream = false)
        p.client.sendData(id, ByteArray(10), 0, 10, endStream = false)
        p.pump()
        p.server.sendHeaders(id, OK, endStream = false)
        p.server.sendData(id, "done".encodeToByteArray(), 0, 4, endStream = true) // half-closed (local)
        p.server.release(id) // the handler is done; the client still sends
        p.pump()
        val reset = p.clientGot<H2Event.StreamReset>().single()
        assertEquals(Http2ErrorCode.NO_ERROR, reset.code)
        // the response was complete before the reset (the frames went out in order)
        assertTrue(p.clientGot<H2Event.Data>().single().endStream)
        assertEquals(0, p.server.activeStreams)
    }

    /** How the client's side of the stream stands when the server's deferred RST_STREAM NO_ERROR would go out. */
    private enum class ClientSide { StillOpen, EndedMeanwhile }

    /**
     * RFC 9113 section 8.1: the server asks the client to stop "after sending a complete response". The driver's own
     * RST_STREAM NO_ERROR on a stream whose complete response is still queued (its END_STREAM not written yet: a server's
     * WebSocket over HTTP/2 stopped at once at a server stop, RFC 8441 section 5) goes out after the response's last frame,
     * as [releasedRequestStillSendingIsStoppedWithNoErrorAfterTheResponse] does for a release. Before, the reset dropped
     * the queued END_STREAM (RST_STREAM is the last frame, section 5.4.2, so what is queued is dropped) and the client saw
     * the stream stopped without the response's end (ServerWebSocketH2Test.negative_stopReleasesTheEndHeldForPongs on
     * Android, a slow writer). A client that ended its side meanwhile closed the stream both ways: no RST_STREAM goes out
     * then (section 5.1).
     */
    private fun noErrorResetAfterTheQueuedResponse(client: ClientSide) {
        val p = RawH2Peer(Role.SERVER)
        p.handshake()
        p.send(p.headers(1, endStream = false)) // a request still open (a WebSocket's CONNECT)
        p.read()
        p.core.sendHeaders(1, OK, endStream = false)
        p.read()
        assertEquals(3, p.core.sendData(1, "bye".encodeToByteArray(), 0, 3, endStream = true)) // queued, not written
        repeat(2) { p.core.reset(1, Http2ErrorCode.NO_ERROR, p.now) } // a second one changes nothing
        if (client == ClientSide.EndedMeanwhile) p.send(p.data(1, 0, endStream = true))
        val out = p.read().filter { it.streamId == 1 }
        val data = assertIs<Frame.Data>(out.first(), "the response's last frame first")
        assertTrue(data.endStream, "the response's END_STREAM was not dropped")
        when (client) {
            ClientSide.StillOpen -> {
                assertEquals(listOf(Http2ErrorCode.NO_ERROR.code), p.resets().map { it.errorCode }, "then the reset")
                assertIs<Frame.RstStream>(out.last())
            }

            ClientSide.EndedMeanwhile -> {
                assertEquals(emptyList(), p.resets(), "a stream closed both ways gets no RST_STREAM")
            }
        }
        p.core.release(1)
        p.read()
        assertEquals(0, p.core.activeStreams)
        assertTrue(p.resets().size <= 1, "one RST_STREAM per stream at most")
    }

    @Test fun negative_aNoErrorResetOfAQueuedCompleteResponseGoesAfterIt() = noErrorResetAfterTheQueuedResponse(ClientSide.StillOpen)

    @Test fun negative_aNoErrorResetOfAQueuedResponseSendsNothingOnceTheClientEnded() =
        noErrorResetAfterTheQueuedResponse(ClientSide.EndedMeanwhile)

    /** A CANCEL after a NO_ERROR reset that waits for the response's frames is still the stream's last frame, at once. */
    @Test
    fun negative_aCancelAfterAWaitingNoErrorResetDropsTheResponse() {
        val p = RawH2Peer(Role.SERVER)
        p.handshake()
        p.send(p.headers(1, endStream = false))
        p.read()
        p.core.sendHeaders(1, OK, endStream = false)
        p.read()
        assertEquals(3, p.core.sendData(1, "bye".encodeToByteArray(), 0, 3, endStream = true))
        p.core.reset(1, Http2ErrorCode.NO_ERROR, p.now)
        p.core.reset(1, Http2ErrorCode.CANCEL, p.now)
        val out = p.read().filter { it.streamId == 1 }
        assertEquals(listOf(Http2ErrorCode.CANCEL.code), out.map { assertIs<Frame.RstStream>(it).errorCode })
        p.core.release(1)
        p.read()
        assertEquals(0, p.core.activeStreams)
        assertEquals(1, p.resets().size, "one RST_STREAM per stream")
    }

    /**
     * Any other reset of a stream with a queued response is not the stop of section 8.1: RST_STREAM is the stream's last
     * frame (section 5.4.2) and what was queued is dropped, as before.
     */
    @Test
    fun negative_aCancelOfAQueuedCompleteResponseDropsIt() {
        val p = RawH2Peer(Role.SERVER)
        p.handshake()
        p.send(p.headers(1, endStream = false))
        p.read()
        p.core.sendHeaders(1, OK, endStream = false)
        p.read()
        assertEquals(3, p.core.sendData(1, "bye".encodeToByteArray(), 0, 3, endStream = true))
        p.core.reset(1, Http2ErrorCode.CANCEL, p.now)
        val out = p.read().filter { it.streamId == 1 }
        assertEquals(listOf(Http2ErrorCode.CANCEL.code), out.map { assertIs<Frame.RstStream>(it).errorCode })
    }

    /** A handler still reading the request (not released) is not cut off by its own complete response. */
    @Test
    fun completeResponseBeforeReleaseLeavesTheRequestOpen() {
        val p = H2Pair()
        val id = p.client.openStream(GET, endStream = false)
        p.pump()
        p.server.sendHeaders(id, OK, endStream = true)
        p.pump()
        assertTrue(p.clientGot<H2Event.StreamReset>().isEmpty())
        assertEquals(1, p.client.sendData(id, byteArrayOf(1), 0, 1, endStream = true))
        p.pump()
        assertTrue(p.serverGot<H2Event.Data>().single().endStream)
    }

    /**
     * RFC 9113 section 5.4.2: an endpoint MUST NOT send a RST_STREAM in response to a RST_STREAM; section 5.1: nothing but
     * PRIORITY goes out on a closed stream. The driver's reset of a stream the peer reset, or that ended both ways, sends
     * nothing.
     */
    @Test
    fun negative_noResetOfAStreamThePeerResetOrThatEnded() {
        val p = RawH2Peer(Role.SERVER)
        p.handshake()
        p.send(p.headers(1, endStream = false), p.headers(3, endStream = true))
        p.send(FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
        p.core.sendHeaders(3, OK, endStream = true) // 3 ends both ways
        p.read()
        p.core.reset(1, Http2ErrorCode.INTERNAL_ERROR, p.now)
        p.core.reset(3, Http2ErrorCode.INTERNAL_ERROR, p.now)
        p.core.release(1)
        p.core.release(3)
        p.read()
        assertEquals(emptyList(), p.resets().map { it.streamId }, "no RST_STREAM after the peer's, none on an ended stream")
    }

    @Test
    fun interimResponsesThenFinalThenTrailers() {
        val p = H2Pair()
        val id = p.client.openStream(GET, endStream = true)
        p.pump()
        p.server.sendHeaders(id, listOf(":status" to "103", "link" to "</s.css>"), endStream = false)
        p.server.sendHeaders(id, OK, endStream = false)
        p.server.sendData(id, byteArrayOf(1), 0, 1, endStream = false)
        p.server.sendHeaders(id, listOf("x-checksum" to "1"), endStream = true)
        p.pump()
        val h = p.clientGot<H2Event.HeadersReceived>()
        assertEquals(listOf("103", "200"), h.take(2).map { it.fields[0].second })
        assertEquals(listOf("x-checksum" to "1"), h[2].fields)
        assertTrue(h[2].endStream)
        p.client.release(id)
        assertEquals(0, p.client.activeStreams)
    }

    @Test
    fun negative_dataOnClosedStreamIsStreamClosed() {
        val peer = RawH2Peer(Role.SERVER, steadyWindow)
        peer.handshake()
        peer.send(peer.headers(1, endStream = true)) // the request is complete: half-closed (remote)
        peer.send(peer.data(1, 3))
        peer.assertStreamError(1, Http2ErrorCode.STREAM_CLOSED) // section 5.1, half-closed (remote)
        // a stream the peer reset is closed: DATA on it is STREAM_CLOSED too (section 6.1)
        peer.send(peer.headers(3, endStream = false), FrameEncoder.rstStream(3, Http2ErrorCode.CANCEL.code), peer.data(3, 1))
        peer.assertStreamError(3, Http2ErrorCode.STREAM_CLOSED)
        // and their DATA still counted toward the connection window (section 6.9): the credit comes back
        for (id in listOf(1, 3)) peer.assertLateDataIsCredited(id)
        // a closed stream we no longer remember (one of many): DATA on it is still STREAM_CLOSED (section 6.1)
        val many = RawH2Peer(Role.SERVER, steadyWindow)
        many.handshake()
        for (i in 0 until 600) {
            val id = 1 + 2 * i
            many.send(many.headers(id, endStream = true))
            many.core.sendHeaders(id, OK, endStream = true)
            many.core.release(id)
            many.read()
        }
        many.send(many.data(1, 1))
        many.assertStreamError(1, Http2ErrorCode.STREAM_CLOSED)
        many.assertLateDataIsCredited(1)
    }

    /** A connection window that does not grow: a WINDOW_UPDATE is credit given back, nothing else. */
    private val steadyWindow = http2Settings { maxConnectionWindow = Http2Settings.Default.initialConnectionWindow.toLong() }

    /**
     * More DATA than the whole connection window on the closed stream [id]: the connection gives the credit back as it goes
     * (all but the quarter of a window it may hold until the next update), so the peer never runs out of it.
     */
    private fun RawH2Peer.assertLateDataIsCredited(id: Int) {
        val window = Http2Settings.Default.initialConnectionWindow
        val frame = 16_384
        val frames = window / frame + 1
        var credited = 0L
        repeat(frames) {
            send(data(id, frame))
            for (u in read().filterIsInstance<Frame.WindowUpdate>()) if (u.streamId == 0) credited += u.increment
        }
        assertEquals(false, core.isClosed, "DATA on the closed stream $id used the connection window up")
        assertTrue(credited >= frames.toLong() * frame - window / 4, "$credited of ${frames * frame} bytes on stream $id came back")
    }

    /**
     * RFC 9113 section 5.1, "closed": an endpoint MAY treat a frame on a closed stream as a connection error of type
     * STREAM_CLOSED (RFC 7540 made it a MUST after END_STREAM both ways; h2spec http2/5.1/12 checks it). A HEADERS frame on a
     * stream that ended both ways (released or still held by its handler) or that the peer reset ends the connection.
     */
    @Test
    fun negative_headersOnAClosedStreamIsAConnectionError() {
        for (held in listOf(false, true)) {
            val p = RawH2Peer(Role.SERVER)
            p.handshake()
            p.send(p.headers(1, endStream = true))
            p.core.sendHeaders(1, OK, endStream = true) // closed both ways
            if (!held) p.core.release(1)
            p.read()
            p.send(p.headers(1, endStream = true))
            p.assertConnectionError(Http2ErrorCode.STREAM_CLOSED)
        }
        val reset = RawH2Peer(Role.SERVER)
        reset.handshake()
        reset.send(reset.headers(1, endStream = false), FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
        reset.core.release(1)
        reset.send(reset.headers(1, endStream = true))
        reset.assertConnectionError(Http2ErrorCode.STREAM_CLOSED)
        // the same rule on a client: a second response on a stream that ended both ways
        val client = RawH2Peer(Role.CLIENT)
        client.handshake()
        val id = client.core.openStream(GET, endStream = true)
        client.read()
        client.send(client.headers(id, OK, endStream = true))
        client.core.release(id)
        client.send(client.headers(id, OK, endStream = true))
        client.assertConnectionError(Http2ErrorCode.STREAM_CLOSED)
    }

    @Test
    fun framesOnAStreamWeResetAreDiscarded() {
        val peer = RawH2Peer(Role.SERVER, steadyWindow)
        peer.handshake()
        peer.send(peer.headers(1, endStream = false))
        peer.core.reset(1, Http2ErrorCode.CANCEL, 0)
        peer.read()
        val before = peer.resets().size
        // section 5.1: frames the peer sent before it saw our RST_STREAM are processed minimally, without another reset
        peer.send(peer.data(1, 100), peer.headers(1, listOf("x-t" to "1"), endStream = true), FrameEncoder.windowUpdate(1, 10))
        peer.read()
        assertEquals(before, peer.resets().size)
        assertEquals(false, peer.core.isClosed)
        peer.assertLateDataIsCredited(1) // discarded, not lost for the connection window (section 6.9)
        assertEquals(before, peer.resets().size)
    }

    @Test
    fun negative_noResetOnIdleStream() {
        // section 6.4: RST_STREAM MUST NOT be sent for an idle stream, whatever the driver asks
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        c.core.reset(1, Http2ErrorCode.CANCEL, 0) // never opened
        c.core.reset(2, Http2ErrorCode.CANCEL, 0) // a server's identifier
        assertEquals(emptyList(), c.read().filterIsInstance<Frame.RstStream>())
    }

    @Test
    fun negative_resetBeforeTheHeadersAreWrittenSendsNothing() {
        // section 6.4: a stream whose HEADERS never left is idle to the peer: no RST_STREAM, and the request is retry-safe
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        val a = c.core.openStream(GET, endStream = true)
        c.core.reset(a, Http2ErrorCode.CANCEL, 0)
        val r = c.events().only<H2Event.StreamReset>()
        assertEquals(a, r.streamId)
        assertTrue(r.notProcessed)
        val b = c.core.openStream(GET, endStream = true)
        val out = c.read()
        assertEquals(emptyList(), out.filterIsInstance<Frame.RstStream>())
        assertEquals(listOf(b), out.filterIsInstance<Frame.Headers>().map { it.streamId }) // b implicitly closes a (section 5.1.1)
        // after the HEADERS are written, a reset is a RST_STREAM
        c.core.reset(b, Http2ErrorCode.CANCEL, 0)
        assertEquals(listOf(b), c.read().filterIsInstance<Frame.RstStream>().map { it.streamId })
        // a connection error reports a request whose HEADERS were never written as not processed, a written one as maybe
        // processed
        val d = RawH2Peer(Role.CLIENT)
        d.handshake()
        val sent = d.core.openStream(GET, endStream = true)
        d.read()
        val queued = d.core.openStream(GET, endStream = true)
        d.send(FrameEncoder.raw(0x4, 0, 1, ByteArray(0))) // SETTINGS on a stream: PROTOCOL_ERROR
        val resets = d.events().filterIsInstance<H2Event.StreamReset>().associateBy { it.streamId }
        assertEquals(false, resets.getValue(sent).notProcessed)
        assertEquals(true, resets.getValue(queued).notProcessed)
    }

    @Test
    fun negative_streamErrorInsideAFieldBlockIsAConnectionError() {
        // sections 6.2, 6.10: HEADERS on 3 without END_HEADERS, then a PRIORITY of the wrong length on 1 (a stream error on
        // its own): inside a field block it is a connection PROTOCOL_ERROR
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1, endStream = false))
        val b = s.hpackOut.encode(GET)
        s.send(FrameEncoder.headers(3, b.copyOfRange(0, 2), endStream = true, endHeaders = false))
        s.send(FrameEncoder.raw(0x2, 0, 1, ByteArray(4)))
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    @Test
    fun negative_status101IsMalformed() {
        // section 8.6: HTTP/2 does not support 101 (Switching Protocols)
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        val id = c.core.openStream(GET, endStream = true)
        c.read()
        c.send(c.headers(id, listOf(":status" to "101"), endStream = false))
        c.assertStreamError(id, Http2ErrorCode.PROTOCOL_ERROR)
        assertEquals(emptyList(), c.allEvents.filterIsInstance<H2Event.HeadersReceived>())
    }

    @Test
    fun negative_decoderTableStartsAt4096UntilOurSettingsAreAcknowledged() {
        // section 4.3.1: both tables start at 4096; our larger SETTINGS_HEADER_TABLE_SIZE holds only once acknowledged
        val s =
            RawH2Peer(
                Role.SERVER,
                http2Settings {
                    headerTableSize = 65_536
                },
            )
        s.send(io.kuicksilver.http2.frame.H2.PREFACE, FrameEncoder.settings(IntArray(0), LongArray(0)))
        val update8192 = byteArrayOf(0x3f, 0xe1.toByte(), 0x3f, 0x82.toByte()) // a table size update to 8192, then :method GET
        s.send(FrameEncoder.headers(1, update8192, endStream = true, endHeaders = true))
        s.assertConnectionError(Http2ErrorCode.COMPRESSION_ERROR)
        val ok =
            RawH2Peer(
                Role.SERVER,
                http2Settings {
                    headerTableSize = 65_536
                },
            )
        ok.handshake() // includes our ACK
        ok.send(FrameEncoder.headers(1, update8192, endStream = true, endHeaders = true))
        assertEquals(1, ok.events().filterIsInstance<H2Event.HeadersReceived>().size)
    }

    @Test
    fun pingAnswerGoesFirst() {
        // section 6.7: PING responses SHOULD be given higher priority than any other frame
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.core.ping(0)
        s.send(s.headers(1, endStream = false), FrameEncoder.ping(false, 42))
        s.core.reset(1, Http2ErrorCode.CANCEL, 0)
        val out = s.read()
        val first = out.first() as Frame.Ping
        assertTrue(first.ack)
        assertEquals(42L, first.payload)
    }

    @Test
    fun negative_evenStreamFromClientIsProtocolError() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(peer.headers(2))
        peer.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // section 5.1.1
    }

    @Test
    fun negative_streamIdDecreasingIsProtocolError() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(peer.headers(5))
        peer.send(peer.headers(3)) // 3 was implicitly closed by 5 (section 5.1.1)
        peer.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    @Test
    fun negative_framesOnIdleStreamsAreProtocolErrors() {
        for (frame in listOf(
            FrameEncoder.data(1, ByteArray(1), 0, 1, false),
            FrameEncoder.rstStream(1, 0),
            FrameEncoder.windowUpdate(1, 1),
        )) {
            val peer = RawH2Peer(Role.SERVER)
            peer.handshake()
            peer.send(frame)
            peer.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // section 5.1, idle; section 6.4
        }
        // a client: HEADERS on a stream it never opened, or a server-initiated one (no push)
        for (id in listOf(1, 2)) {
            val peer = RawH2Peer(Role.CLIENT)
            peer.handshake()
            peer.send(peer.headers(id, OK))
            peer.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        }
    }

    @Test
    fun priorityOnIdleStreamIsAllowedAndIgnored() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(FrameEncoder.priority(9, 0)) // section 6.3: any state, idle included
        peer.send(peer.headers(3)) // 9 was not opened by PRIORITY: 3 is still a new stream
        assertEquals(3, peer.events().only<H2Event.HeadersReceived>().streamId)
        assertEquals(emptyList(), peer.read().filterIsInstance<Frame.GoAway>())
    }

    @Test
    fun negative_selfDependencyIsStreamError() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(peer.headers(1, endStream = false, dependency = 1)) // section 5.3.1
        peer.assertStreamError(1, Http2ErrorCode.PROTOCOL_ERROR)
        peer.send(peer.headers(3, endStream = false), FrameEncoder.priority(3, 3))
        peer.assertStreamError(3, Http2ErrorCode.PROTOCOL_ERROR)
    }

    /**
     * RFC 9218 section 2.1: "A server that receives SETTINGS_NO_RFC7540_PRIORITIES with a value of 1 MUST ignore HTTP/2
     * priority signals." After that setting a self-dependent HEADERS or PRIORITY is accepted and ignored, not reset.
     */
    @Test
    fun selfDependencyIgnoredAfterNoRfc7540Priorities() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(1)))
        peer.send(peer.headers(1, endStream = false, dependency = 1), FrameEncoder.priority(1, 1))
        peer.send(peer.headers(3, endStream = false), FrameEncoder.priority(3, 3))
        // trailers on the open stream 3 that name it as their own dependency: ignored as well
        peer.send(peer.headers(3, listOf("x-trailer" to "1"), endStream = true, dependency = 3))
        peer.read()
        assertTrue(peer.resets().isEmpty(), "resets: ${peer.resets().map { it.streamId }}")
        assertEquals(listOf(1, 3, 3), peer.events().filterIsInstance<H2Event.HeadersReceived>().map { it.streamId })
    }

    /** Without SETTINGS_NO_RFC7540_PRIORITIES, trailers whose priority fields name their own stream reset it (RFC 7540 section 5.3.1). */
    @Test
    fun negative_selfDependentTrailersAreStreamError() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(peer.headers(3, endStream = false))
        peer.send(peer.headers(3, listOf("x-trailer" to "1"), endStream = true, dependency = 3))
        peer.assertStreamError(3, Http2ErrorCode.PROTOCOL_ERROR)
    }

    /**
     * RFC 9218 section 7.1: "Servers MUST NOT send PRIORITY_UPDATE frames. If a client receives a PRIORITY_UPDATE frame,
     * it MUST respond with a connection error of type PROTOCOL_ERROR." A server ignores it as a frame type it does not
     * implement (RFC 9113 section 5.5).
     */
    @Test
    fun negative_clientRejectsPriorityUpdate() {
        val update = byteArrayOf(0, 0, 7, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 'u'.code.toByte(), '='.code.toByte(), '1'.code.toByte())
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        c.core.openStream(GET, endStream = true)
        c.read()
        c.send(update)
        c.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1), update)
        s.read()
        assertTrue(!s.core.isClosed && s.goAway() == null)
    }

    /**
     * RFC 9218 section 7.1: "If a client receives a PRIORITY_UPDATE frame, it MUST respond with a connection error of type
     * PROTOCOL_ERROR", whatever its length: one too short for a Prioritized Stream ID or above the server's 4096-byte
     * value ceiling is no FRAME_SIZE_ERROR or ENHANCE_YOUR_CALM on a client.
     */
    @Test
    fun negative_clientRejectsPriorityUpdateOfAnyLength() {
        for (length in listOf(0, 2, 4, 4 + 4096 + 1, 9_000)) {
            val c = RawH2Peer(Role.CLIENT)
            c.handshake()
            c.send(FrameEncoder.raw(FrameType.PRIORITY_UPDATE, 0, 0, ByteArray(length)))
            c.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        }
    }

    @Test
    fun negative_frameInsideFieldBlockIsProtocolError() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        val block = peer.hpackOut.encode(GET)
        peer.send(FrameEncoder.headers(1, block.copyOfRange(0, 2), endStream = true, endHeaders = false), FrameEncoder.ping(false, 1))
        peer.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // section 6.10
        val other = RawH2Peer(Role.SERVER)
        other.handshake()
        val b2 = other.hpackOut.encode(GET)
        other.send(
            FrameEncoder.headers(1, b2.copyOfRange(0, 2), true, false),
            FrameEncoder.continuation(3, b2.copyOfRange(2, b2.size), true),
        )
        other.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // a CONTINUATION of another stream
        val third = RawH2Peer(Role.SERVER)
        third.handshake()
        third.send(FrameEncoder.continuation(1, byteArrayOf(0x82.toByte()), true)) // CONTINUATION without HEADERS
        third.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        val fourth = RawH2Peer(Role.SERVER)
        fourth.handshake()
        val b4 = fourth.hpackOut.encode(GET)
        fourth.send(FrameEncoder.headers(1, b4.copyOfRange(0, 2), true, false), FrameEncoder.raw(0xfa, 0, 0, ByteArray(1)))
        fourth.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // even an unknown frame type (section 6.10)
    }

    @Test
    fun fieldBlockSplitOverContinuationFrames() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        val block = peer.hpackOut.encode(GET + ("x-long" to "v".repeat(100)))
        peer.send(
            FrameEncoder.headers(1, block.copyOfRange(0, 10), endStream = true, endHeaders = false),
            FrameEncoder.continuation(1, block.copyOfRange(10, 50), false),
            FrameEncoder.continuation(1, block.copyOfRange(50, block.size), true),
        )
        assertEquals(GET + ("x-long" to "v".repeat(100)), peer.events().only<H2Event.HeadersReceived>().fields)
    }

    @Test
    fun negative_secondFieldSectionWithoutEndStreamIsMalformed() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(peer.headers(1, endStream = false), peer.headers(1, listOf("x-t" to "1"), endStream = false))
        peer.assertStreamError(1, Http2ErrorCode.PROTOCOL_ERROR) // section 8.1: trailers carry END_STREAM
        // a client: an interim response with END_STREAM, and DATA before the final response
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        val a = c.core.openStream(GET, true)
        val b = c.core.openStream(GET, true)
        c.read()
        c.send(c.headers(a, listOf(":status" to "100"), endStream = true))
        c.assertStreamError(a, Http2ErrorCode.PROTOCOL_ERROR)
        c.send(c.data(b, 1))
        c.assertStreamError(b, Http2ErrorCode.PROTOCOL_ERROR)
    }

    @Test
    fun negative_invalidPrefaceOrFirstFrame() {
        val peer = RawH2Peer(Role.SERVER)
        peer.send("GET / HTTP/1.1\r\n\r\n".encodeToByteArray())
        peer.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // section 3.4
        val second = RawH2Peer(Role.SERVER)
        second.send(H2.PREFACE, FrameEncoder.ping(false, 1))
        second.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // the preface ends with SETTINGS
        val client = RawH2Peer(Role.CLIENT)
        client.send(FrameEncoder.settingsAck())
        client.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR) // the server's first frame is SETTINGS (not an ACK)
        // a first frame the decoder refuses is an invalid preface too, not a FRAME_SIZE_ERROR: a PING of 7 bytes, and an
        // HTTP/1.1 answer whose "HTT" reads as a length of 0x485454
        val shortPing = RawH2Peer(Role.SERVER)
        shortPing.send(H2.PREFACE, byteArrayOf(0, 0, 7, 6, 0, 0, 0, 0, 0) + ByteArray(7))
        shortPing.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        val http1 = RawH2Peer(Role.CLIENT)
        http1.send("HTTP/1.1 400 Bad Request\r\n\r\n".encodeToByteArray())
        http1.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        // a malformed SETTINGS stays what section 6.5 makes it
        val badSettings = RawH2Peer(Role.CLIENT)
        badSettings.send(FrameEncoder.raw(FrameType.SETTINGS, 0, 0, ByteArray(7)))
        badSettings.assertConnectionError(Http2ErrorCode.FRAME_SIZE_ERROR)
    }

    @Test
    fun clientPrefaceAndSettings() {
        val peer = RawH2Peer(Role.SERVER)
        val c = H2ConnectionCore(Role.CLIENT, io.kuicksilver.http2.Http2Settings.Default, 0)
        val out = ByteArray(1024)
        val n = c.poll(out, 0, 0)
        assertContentEquals(H2.PREFACE, out.copyOf(24)) // section 3.4
        peer.send(out.copyOf(n))
        val s = peer.events()
        assertTrue(H2Event.SettingsChanged in s)
        val settings = assertIs<Frame.Settings>(peer.read().first())
        assertEquals(false, settings.ack) // the server's preface
        // the client's SETTINGS: no push (section 6.5.2); no SETTINGS_NO_RFC7540_PRIORITIES, since the client sends RFC
        // 7540 signals until the server says it ignores them (RFC 9218 section 2.1.1)
        val decoded =
            io.kuicksilver.http2.frame
                .FrameDecoder()
        decoded.feed(out, 24, n - 24)
        val cs = assertIs<Frame.Settings>(decoded.next())
        val map = cs.ids.indices.associate { cs.ids[it] to cs.values[it] }
        assertEquals(0L, map[SettingId.ENABLE_PUSH])
        assertEquals(null, map[SettingId.NO_RFC7540_PRIORITIES])
        assertEquals(524_288L, map[SettingId.INITIAL_WINDOW_SIZE])
        decoded.feed(out, 24 + 9 + cs.ids.size * 6, n - 24 - 9 - cs.ids.size * 6)
        assertEquals(786_432 - 65_535, assertIs<Frame.WindowUpdate>(decoded.next()).increment) // the connection window
    }

    @Test
    fun negative_pushPromiseRefused() {
        // before our SETTINGS (ENABLE_PUSH = 0) were acknowledged a push may still come: decoded, then cancelled
        val c = RawH2Peer(Role.CLIENT)
        c.send(FrameEncoder.settings(IntArray(0), LongArray(0)))
        val id = c.core.openStream(GET, true)
        c.read()
        c.send(FrameEncoder.pushPromise(id, 2, c.hpackOut.encode(GET), endHeaders = true))
        c.assertStreamError(2, Http2ErrorCode.CANCEL)
        // after the acknowledgement it is a connection error (section 6.6)
        c.send(FrameEncoder.settingsAck(), FrameEncoder.pushPromise(id, 4, c.hpackOut.encode(GET), endHeaders = true))
        c.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        // the refused promise of stream 4 was never processed: the GOAWAY names the cancelled push, 2 (section 6.8: "the
        // highest-numbered stream identifier for which the sender of the GOAWAY frame might have taken some action on")
        assertEquals(2, c.goAway()!!.lastStreamId)
        // a server never accepts one (section 8.4)
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(
            s.headers(1, endStream = false),
            FrameEncoder.raw(FrameType.PUSH_PROMISE, FrameFlags.END_HEADERS, 1, byteArrayOf(0, 0, 0, 2, 0x82.toByte())),
        )
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    /**
     * RFC 9113 section 6.6: "A receiver MUST treat the receipt of a PUSH_PROMISE on a stream that is neither "open" nor
     * "half-closed (local)" as a connection error (Section 5.4.1) of type PROTOCOL_ERROR. However, an endpoint that has sent
     * RST_STREAM on the associated stream MUST handle PUSH_PROMISE frames that might have been created before the RST_STREAM
     * frame is received and processed." A request dropped before its HEADERS were written (and released by the driver) had
     * no RST_STREAM: a PUSH_PROMISE on it, before our SETTINGS_ENABLE_PUSH = 0 is acknowledged, is the peer's error, whether
     * the stream is still idle to the peer (section 5.1) or a later request closed it (section 5.1.1); DATA on the closed one
     * is a stream error STREAM_CLOSED (section 6.1), HEADERS a connection error STREAM_CLOSED (section 5.1, "closed": the
     * stream closed without a reset of ours). Found by http2.connectionClient.
     */
    @Test
    fun negative_pushPromiseOnARequestDroppedBeforeItsHeadersIsAConnectionError() {
        fun dropped(c: RawH2Peer): Int {
            val id = c.core.openStream(GET, endStream = true)
            c.core.reset(id, Http2ErrorCode.CANCEL, 0)
            c.events()
            c.core.release(id)
            return id
        }
        // still idle to the peer: nothing of ours was written
        val idle = RawH2Peer(Role.CLIENT)
        idle.send(FrameEncoder.settings(IntArray(0), LongArray(0))) // our SETTINGS stay unacknowledged
        val a = dropped(idle)
        idle.send(FrameEncoder.pushPromise(a, 2, idle.hpackOut.encode(GET), endHeaders = true))
        idle.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        assertEquals(emptyList(), idle.resets(), "no RST_STREAM for the promise")
        // judged as idle (section 5.1), not by what the core remembers of the dropped stream
        assertEquals("PUSH_PROMISE on idle stream $a", idle.goAway()!!.debug.decodeToString())

        // closed by a later request whose HEADERS went
        fun closedByALater(): Pair<RawH2Peer, Int> {
            val later = RawH2Peer(Role.CLIENT)
            later.send(FrameEncoder.settings(IntArray(0), LongArray(0)))
            val b = dropped(later)
            val next = later.core.openStream(GET, endStream = false)
            assertEquals(listOf(next), later.read().filterIsInstance<Frame.Headers>().map { it.streamId })
            return later to b
        }
        closedByALater().let { (later, b) ->
            later.send(FrameEncoder.pushPromise(b, 2, later.hpackOut.encode(GET), endHeaders = true))
            later.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        }
        closedByALater().let { (later, b) ->
            later.send(later.data(b, 1, endStream = false))
            later.assertStreamError(b, Http2ErrorCode.STREAM_CLOSED)
        }
        closedByALater().let { (later, b) ->
            later.send(later.headers(b, OK, endStream = true))
            later.assertConnectionError(Http2ErrorCode.STREAM_CLOSED)
        }
        // a request we did reset with a RST_STREAM still takes a promise that crossed it: decoded, then cancelled
        val crossed = RawH2Peer(Role.CLIENT)
        crossed.send(FrameEncoder.settings(IntArray(0), LongArray(0)))
        val c = crossed.core.openStream(GET, endStream = false)
        crossed.read()
        crossed.core.reset(c, Http2ErrorCode.CANCEL, 0)
        crossed.events()
        crossed.core.release(c)
        assertEquals(listOf(c), crossed.read().filterIsInstance<Frame.RstStream>().map { it.streamId })
        crossed.send(FrameEncoder.pushPromise(c, 2, crossed.hpackOut.encode(GET), endHeaders = true))
        crossed.assertStreamError(2, Http2ErrorCode.CANCEL)
        assertEquals(false, crossed.core.isClosed)
    }

    /**
     * RFC 9113 section 5.1.1: a later request's HEADERS close a request of ours dropped before its HEADERS were written, for
     * the peer as for us, whether or not the driver released the dropped one yet; section 6.1: DATA there is a stream error
     * STREAM_CLOSED, and the connection stays. Before the release the core took the stream for one still idle to the peer
     * (its HEADERS not sent) and ended the connection with PROTOCOL_ERROR.
     */
    @Test
    fun negative_dataOnARequestDroppedUnsentThenClosedByALaterOneIsStreamClosedReleasedOrNot() {
        for (releasedFirst in listOf(true, false)) {
            val c = RawH2Peer(Role.CLIENT)
            c.handshake()
            val dropped = c.core.openStream(GET, endStream = true)
            c.core.reset(dropped, Http2ErrorCode.CANCEL, 0)
            c.events()
            if (releasedFirst) c.core.release(dropped)
            val later = c.core.openStream(GET, endStream = false)
            assertEquals(listOf(later), c.read().filterIsInstance<Frame.Headers>().map { it.streamId })
            c.send(c.data(dropped, 1, endStream = false))
            c.assertStreamError(dropped, Http2ErrorCode.STREAM_CLOSED)
            assertEquals(false, c.core.isClosed, "released first: $releasedFirst")
            if (!releasedFirst) c.core.release(dropped)
            // one RST_STREAM per stream: a second DATA is discarded
            c.send(c.data(dropped, 1, endStream = false))
            c.read()
            assertEquals(1, c.resets().count { it.streamId == dropped }, "released first: $releasedFirst")
            // while it is still idle to the peer (no later request went), DATA on it is PROTOCOL_ERROR either way
            val idle = RawH2Peer(Role.CLIENT)
            idle.handshake()
            val unsent = idle.core.openStream(GET, endStream = true)
            idle.core.reset(unsent, Http2ErrorCode.CANCEL, 0)
            idle.events()
            if (releasedFirst) idle.core.release(unsent)
            idle.send(idle.data(unsent, 1, endStream = false))
            idle.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        }
    }

    /**
     * RFC 9113 section 5.4.2: "A RST_STREAM is the last frame that an endpoint can send on a stream." A stream that ended
     * both ways while our last frames were still queued (closed for us, its frames to flush) gets the peer's DATA after its
     * END_STREAM, a stream error STREAM_CLOSED: the queued frames are dropped with the reset, never written after it, and
     * their DATA gives the connection window back. Found by http2.connectionServer and http2.connectionClient.
     */
    @Test
    fun negative_nothingFollowsOurResetOfAStreamWithFramesQueued() {
        // server: the request ended, our whole response is queued (the stream is closed for us), the client sends DATA
        val s = RawH2Peer(Role.SERVER).also { it.handshake() }
        s.send(s.headers(1, endStream = true))
        s.events()
        s.core.sendHeaders(1, OK, endStream = false)
        assertEquals(100, s.core.sendData(1, ByteArray(100), 0, 100, endStream = true))
        s.send(s.data(1, 0, endStream = false))
        val after = s.read().filter { it.streamId == 1 }
        assertEquals(listOf("RstStream"), after.map { it::class.simpleName!! }, "nothing on the stream but the reset")
        assertEquals(Http2ErrorCode.STREAM_CLOSED.code, (after.single() as Frame.RstStream).errorCode)
        assertEquals(H2.DEFAULT_WINDOW.toLong(), s.core.connectionSendWindowAccounted, "the dropped DATA gave its window back")
        assertTrue(s.core.sendWindowConserved)
        // client: the request's HEADERS went, its last DATA is queued, the server's response ends the stream, then DATA
        val c = RawH2Peer(Role.CLIENT).also { it.handshake() }
        val id = c.core.openStream(GET, endStream = false)
        c.read()
        assertEquals(100, c.core.sendData(id, ByteArray(100), 0, 100, endStream = true))
        c.send(c.headers(id, OK, endStream = true), c.data(id, 0, endStream = false))
        val frames = c.read().filter { it.streamId == id }
        assertEquals(listOf("RstStream"), frames.map { it::class.simpleName!! })
        assertTrue(c.core.sendWindowConserved)
    }

    /**
     * RFC 9113 section 5.1: a stream is idle until its HEADERS are sent, and "Receiving any frame other than HEADERS or
     * PRIORITY on a stream in this state MUST be treated as a connection error (Section 5.4.1) of type PROTOCOL_ERROR"; a
     * server cannot open a client's stream either (section 5.1.1). A request whose HEADERS are still queued is idle to the
     * server, so a response, DATA, WINDOW_UPDATE or RST_STREAM on it is a connection error; a PRIORITY frame is not.
     * Found by http2.connectionClient (the response arrived before the request was written).
     */
    @Test
    fun negative_framesOnARequestNotYetWrittenAreOnAnIdleStream() {
        val frames: List<(RawH2Peer, Int) -> ByteArray> =
            listOf(
                { p, id -> p.headers(id, OK, endStream = true) },
                { p, id -> p.data(id, 1) },
                { _, id -> FrameEncoder.windowUpdate(id, 100) },
                { _, id -> FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code) },
            )
        for (frame in frames) {
            val c = RawH2Peer(Role.CLIENT).also { it.handshake() }
            val id = c.core.openStream(GET, endStream = true) // queued, not written
            c.send(frame(c, id))
            c.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        }
        val c = RawH2Peer(Role.CLIENT).also { it.handshake() }
        val id = c.core.openStream(GET, endStream = true)
        c.send(FrameEncoder.priority(id, 0))
        assertEquals(false, c.core.isClosed)
        assertEquals(listOf(id), c.read().filterIsInstance<Frame.Headers>().map { it.streamId })
    }

    /**
     * A request dropped before its HEADERS went out (the application cancelled it) stays idle to the server as long as no
     * later stream of ours was used (RFC 9113 section 5.1.1: only "When a stream transitions out of the "idle" state" do
     * the idle ones below it "immediately transition to "closed""), so a frame on it is a connection error PROTOCOL_ERROR
     * (section 5.1), also after the core forgot the stream; once a later request was written it is closed, and a frame on
     * it is not.
     */
    @Test
    fun negative_framesOnADroppedRequestThatNeverWentOutAreOnAnIdleStream() {
        val c = RawH2Peer(Role.CLIENT).also { it.handshake() }
        val a = c.core.openStream(GET, endStream = true)
        c.read()
        val b = c.core.openStream(GET, endStream = true)
        c.core.reset(b, Http2ErrorCode.CANCEL, c.now) // never written
        c.events()
        c.core.release(b)
        c.read()
        assertEquals(listOf(a), c.written.filterIsInstance<Frame.Headers>().map { it.streamId })
        c.send(c.data(b, 1))
        c.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)

        val d = RawH2Peer(Role.CLIENT).also { it.handshake() }
        val x = d.core.openStream(GET, endStream = true)
        d.core.reset(x, Http2ErrorCode.CANCEL, d.now)
        d.events()
        d.core.release(x)
        d.core.openStream(GET, endStream = true)
        d.read() // the later request went out: stream x is closed now
        d.send(FrameEncoder.windowUpdate(x, 100))
        assertEquals(false, d.core.isClosed)
    }

    /**
     * RFC 9113 section 6.4: "RST_STREAM frames MUST NOT be sent for a stream in the "idle" state", and a request whose
     * HEADERS are still queued is idle to the server (section 5.1). A PRIORITY frame is allowed there (section 6.3), so an
     * invalid one (a stream that depends on itself, RFC 7540 section 5.3.1; a length other than 5 octets, RFC 9113 section
     * 6.3: stream errors) cannot be answered with the stream's reset: it ends the connection (section 5.4.1: "an endpoint MAY
     * choose to treat a stream error as a connection error"), as on any other idle stream.
     */
    @Test
    fun negative_anInvalidPriorityFrameOnAQueuedRequestSendsNoRstStream() {
        // a PRIORITY frame of 4 octets on stream 1
        val short = byteArrayOf(0, 0, 4, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0)
        val cases =
            listOf(
                FrameEncoder.priority(1, dependency = 1) to Http2ErrorCode.PROTOCOL_ERROR,
                short to Http2ErrorCode.FRAME_SIZE_ERROR,
            )
        for ((frame, code) in cases) {
            val c = RawH2Peer(Role.CLIENT).also { it.handshake() }
            assertEquals(1, c.core.openStream(GET, endStream = true)) // queued, not written
            c.send(frame)
            c.assertConnectionError(code)
            assertEquals(emptyList(), c.resets(), "RST_STREAM on a stream the server has not seen ($code)")
            assertEquals(emptyList(), c.written.filterIsInstance<Frame.Headers>(), "the request is not sent after the connection's end")
            val reset = c.allEvents.filterIsInstance<H2Event.StreamReset>().single()
            assertEquals(true, reset.notProcessed, "the request never left: it can be sent again")
        }
        // once the HEADERS are written the stream is open, and the same frames are its stream errors
        for ((frame, code) in cases) {
            val c = RawH2Peer(Role.CLIENT).also { it.handshake() }
            c.core.openStream(GET, endStream = true)
            c.read()
            c.send(frame)
            c.assertStreamError(1, code)
        }
    }

    /**
     * RFC 9113 section 5.4.2: "A RST_STREAM is the last frame that an endpoint can send on a stream". A stream we reset
     * stays reset when the peer's own RST_STREAM crosses ours: what the peer sent after it is discarded like every late
     * frame on a stream we reset (same section: "The peer that sends the RST_STREAM frame MUST be prepared to receive any
     * frames that were sent or enqueued for sending by the remote peer. These frames can be ignored"), not answered with a
     * second RST_STREAM. Found by http2.connectionServer.
     */
    @Test
    fun negative_thePeersResetOfAStreamWeResetDoesNotMakeUsResetItAgain() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(peer.headers(1, endStream = false))
        peer.send(FrameEncoder.windowUpdate(1, 0)) // a stream error (section 6.9): our RST_STREAM
        peer.assertStreamError(1, Http2ErrorCode.PROTOCOL_ERROR)
        peer.send(FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code)) // the peer's own, crossing ours
        peer.send(peer.data(1, 0, endStream = true)) // and what it sent before it saw ours
        peer.read()
        assertEquals(1, peer.resets().count { it.streamId == 1 }, "RST_STREAM frames on stream 1")
        assertEquals(false, peer.core.isClosed)
        // also once the application let go of the stream
        peer.core.release(1)
        peer.send(peer.data(1, 0, endStream = true))
        peer.read()
        assertEquals(1, peer.resets().count { it.streamId == 1 }, "RST_STREAM frames on stream 1 after its release")
    }
}
