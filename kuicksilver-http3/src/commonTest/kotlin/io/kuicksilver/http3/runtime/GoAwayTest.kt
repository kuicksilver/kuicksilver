// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.message.GlitchLimiter
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webtransport.readHeaders
import io.kuicksilver.http3.webtransport.wtClientSettings
import io.kuicksilver.http3.webtransport.wtOn
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** Reads frames from the peer's control stream (after its type byte). */
internal suspend fun QuicStream.readControlFrame(): Pair<Long, ByteArray> {
    val t = readVarInt()
    val n = readVarInt()
    return t to
        input.readByteArray(n.toInt())
}

/** How long the server waits for the client to close an idle connection after its GOAWAY. */
private val FALLBACK = H3Session.GOAWAY_CLOSE_FALLBACK

/** A header deadline after GOAWAY below [Http3Settings.maxHeaderBlockTime], which has the same default and starts earlier. */
private val HEAD_DEADLINE = 5.seconds

/** 4 MiB over a path without delay. */
private val TRANSFER = 500.milliseconds

class GoAwayTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun twoPhaseIds() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val ctrl =
                    async {
                        while (true) {
                            val st = c.acceptStream()
                            if (st.readVarInt() ==
                                StreamType.CONTROL
                            ) {
                                return@async st
                            }
                        }
                        @Suppress("UNREACHABLE_CODE")
                        null!!
                    }
                val req = c.openBidi()
                req.output.writeFully(raw.headers(req.id, GET))
                req.output.flushAndClose()
                server.acceptRequest().respond(200).finish()
                launch { server.goAway() }
                val control = ctrl.await()
                val goAways = ArrayList<Long>()
                val at = ArrayList<Duration>()
                while (goAways.size < 2) {
                    val (t, p) = control.readControlFrame()
                    if (t == FrameType.GOAWAY) {
                        goAways += ControlFrames.parseGoAway(p)
                        at += elapsed
                    }
                }
                assertEquals(listOf((1L shl 62) - 4, 4L), goAways)
                assertEquals(50.milliseconds, at[1] - at[0], "two round trips, 50 ms at least")
            }
        }

    /** A hand-driven server answering 200 on the streams it is told to. */
    private suspend fun respond200(
        raw: RawPeer,
        st: QuicStream,
    ) {
        st.input.readAllBytes()
        st.output.writeFully(
            raw.headers(
                st.id,
                listOf(":status" to "200"),
            ),
        )
        st.output.flushAndClose()
    }

    @Test fun goAwayFailsOnlyHigherStreams() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                client.peerSettings.filterNotNull().first()
                val results = (0 until 4).map { async { runCatching { client.request(get("/$it")).status } } }
                val streams = (0 until 4).map { s.acceptBidi() }
                raw.control.output.writeFully(raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(8)))
                raw.control.output.flush()
                client.goAwayReceived.filterNotNull().first()
                for (st in streams.filter { it.id < 8 }) launch { respond200(raw, st) }
                val r = results.awaitAll()
                val byPath = r.map { it.getOrNull() ?: it.exceptionOrNull() }
                assertEquals(2, byPath.count { it == 200 }, "$byPath")
                assertEquals(2, byPath.count { it is Http3Exception.RequestNotProcessed && it.retrySafe }, "$byPath")
            }
        }

    @Test fun requestAfterGoAwayNotProcessed() =
        virtualTest {
            H3Pair.open().useScoped { p ->
                launch { runCatching { p.server.goAway() } }
                p.client.goAwayReceived
                    .filterNotNull()
                    .first()
                val e = assertFailsWith<Http3Exception.RequestNotProcessed> { p.client.request(get()) }
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                assertTrue(e.neverSent, "refused before anything went out")
            }
        }

    /**
     * A request after this client's own GOAWAY was never sent: it fails as retry-safe RequestNotProcessed, so a pool that
     * handed the connection out just before its GOAWAY repeats the request on a new connection (it was an
     * IllegalStateException, which failed the call).
     */
    @Test fun requestAfterOwnGoAwayNotProcessed() =
        virtualTest {
            H3Pair.open().useScoped { p ->
                p.client.goAway()
                val e = assertFailsWith<Http3Exception.RequestNotProcessed> { p.client.request(get()) }
                assertTrue(e.retrySafe)
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                assertTrue(e.neverSent, "refused before anything went out")
                assertEquals("request not sent: this client sent GOAWAY", e.message)
            }
        }

    @Test fun increasingGoAwayIdIsIdError() =
        virtualTest {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                raw.control.output.writeFully(
                    raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(4)) +
                        raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(8)),
                )
                peerMayHaveClosed { raw.control.output.flush() }
                assertEquals(Http3ErrorCode.ID_ERROR, peerSawClose(s))
                assertIs<Http3Exception.Protocol>(client.closed.await())
            }
        }

    @Test fun rejectedResetIsRetrySafe() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                RawPeer(s).openControl()
                val r = async { runCatching { client.request(get()) } }
                val st = s.acceptBidi()
                st.reset(Http3ErrorCode.REQUEST_REJECTED)
                st.stopSending(Http3ErrorCode.REQUEST_REJECTED)
                val e = assertIs<Http3Exception.RequestNotProcessed>(r.await().exceptionOrNull())
                assertTrue(e.retrySafe)
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                assertFalse(e.neverSent, "the request went out: the server rejected it")
            }
        }

    /**
     * The GOAWAY state (phase, sent id, requests in flight) belongs to the session dispatcher: a goAway() from another thread
     * (the Ktor server stops on Dispatchers.IO) runs there, so a request racing it cannot be processed above the announced id.
     */
    @Test fun goAwayRunsOnTheSessionDispatcher() =
        h3Test {
            H3Pair.open().use { p ->
                var seen: kotlin.coroutines.CoroutineContext? = null
                p.server.session.goAwayContextForTest = { seen = it }
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) { p.server.goAway() }
                val interceptor = seen!![kotlin.coroutines.ContinuationInterceptor]
                assertTrue(interceptor === p.server.session.dispatcher, "goAway ran on $interceptor")
            }
        }

    /**
     * The server's GOAWAY idle close must not cut a response the client is still receiving (RFC 9114 section 5.2): a
     * response larger than the flow-control windows is handed to QUIC long before the client has it. The client reads
     * late; the whole body still arrives, and then the client, idle after GOAWAY, closes the connection itself.
     */
    @Test fun aResponseStillBeingReceivedSurvivesTheGoAwayIdleClose() =
        virtualTest {
            H3Pair.open().use { p ->
                val size = 4 * 1024 * 1024
                launch {
                    val r = p.server.acceptRequest()
                    val w = r.respond(200)
                    w.output.writeFully(ByteArray(size) { it.toByte() })
                    w.finish()
                }
                val resp = p.client.request(get())
                launch { p.server.goAway() }
                // the client does not read yet: the old server closed ~200 ms after handing the last bytes to QUIC
                pass(FALLBACK * 2)
                assertFalse(p.server.closed.isCompleted, "closed with the response unread")
                val from = elapsed
                val body = resp.body.readAllBytes()
                assertTrue(elapsed - from < TRANSFER, "it took ${elapsed - from}")
                assertEquals(size, body.size, "the whole response arrived")
                // idle after GOAWAY: the client closes the connection itself, with H3_NO_ERROR
                val e = withTimeout(PROMPT) { p.client.closed.await() } as Http3Exception.Protocol
                assertEquals(Http3ErrorCode.NO_ERROR, e.h3Code)
            }
        }

    /** An idle client that receives GOAWAY closes the connection itself with H3_NO_ERROR (RFC 9114 section 5.2). */
    @Test fun anIdleClientClosesAfterGoAway() =
        virtualTest {
            H3Pair.open().use { p ->
                launch { p.server.goAway() } // the first GOAWAY is enough
                val e = withTimeout(PROMPT) { p.client.closed.await() }
                assertEquals(Http3ErrorCode.NO_ERROR, assertIs<Http3Exception.Protocol>(e).h3Code)
                assertEquals(Initiator.Local, e.initiator)
                val s = withTimeout(PROMPT) { p.server.closed.await() } as Http3Exception.Protocol
                assertEquals(Http3ErrorCode.NO_ERROR, s.h3Code)
                assertEquals(Initiator.Peer, s.initiator)
            }
        }

    /**
     * A client that never closes after GOAWAY (a raw QUIC peer here): the server keeps the connection while its response is
     * unacknowledged, however long that takes, and closes it itself with H3_NO_ERROR only [goAwayCloseFallback] after the
     * response stream finished. The residual risk is documented: such a client must read an acknowledged response within the
     * fallback (3 s by default).
     */
    @Test fun aClientThatNeverClosesIsClosedOnlyAfterItsResponseFinished() =
        virtualTest {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                st.output.writeFully(raw.headers(st.id, GET))
                st.output.flushAndClose()
                val size = 4 * 1024 * 1024
                launch {
                    val w = server.acceptRequest().respond(200)
                    w.output.writeFully(ByteArray(size))
                    w.finish()
                }
                awaitCondition("the request stream read") { server.session.maxRequestId >= st.id }
                launch { server.goAway() }
                // unread for well past the fallback: flow control holds the response back, the stream is not finished
                pass(FALLBACK * 2)
                assertFalse(server.closed.isCompleted, "closed with the response unread")
                val from = elapsed
                val got = st.input.readAllBytes()
                val read = elapsed
                assertTrue(read - from < TRANSFER, "it took ${read - from}")
                assertTrue(got.size > size, "the whole response (frames included) arrived: ${got.size}")
                // finished now; the raw client never closes, so the server does, after the fallback, with H3_NO_ERROR
                val e = c.closed.await() as QuicException.ConnectionLost.ApplicationClosed
                val after = elapsed - read
                assertTrue(after in FALLBACK..FALLBACK + MAX_ACK_DELAY, "the last bytes' acknowledgment, then the fallback: $after")
                assertEquals(Http3ErrorCode.NO_ERROR, e.code)
                assertEquals(Initiator.Peer, e.initiator)
            }
        }

    /** A request below the GOAWAY id whose HEADERS are still arriving counts as in flight: the idle close waits for it (RFC 9114 section 5.2). */
    @Test fun unreadRequestHeadersKeepConnectionOpenAfterGoAway() =
        virtualTest {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val frame = raw.headers(st.id, GET)
                val half = frame.size / 2
                st.output.writeFully(frame, 0, half)
                st.output.flush()
                awaitCondition("the request stream read") { server.session.maxRequestId >= st.id }
                server.goAway()
                pass(FALLBACK * 2)
                assertFalse(server.closed.isCompleted, "the half-received request keeps the connection open")
                st.output.writeFully(frame, half, frame.size)
                st.output.flushAndClose()
                server.acceptRequest().respond(200).finish()
                val resp = withTimeout(PROMPT) { st.input.readAllBytes() }
                val answered = elapsed
                val h = FrameHeaders.parse(resp, 0, resp.size)!!
                assertEquals(FrameType.HEADERS, h.type)
                val fields =
                    io.kuicksilver.http3.qpack.QpackDecoder(0, 0, 65_536).decode(
                        st.id,
                        resp.copyOfRange(h.headerSize, h.headerSize + h.length.toInt()),
                    )
                assertEquals(":status" to "200", (fields as io.kuicksilver.http3.qpack.DecodeResult.Decoded).fields.first())
                server.closed.await()
                val after = elapsed - answered
                assertTrue(after in FALLBACK..FALLBACK + MAX_ACK_DELAY, "the response's acknowledgment, then the fallback: $after")
            }
        }

    /** HEADERS that never complete after GOAWAY do not hold the connection forever: the stream is rejected after a deadline. */
    @Test fun incompleteRequestHeadersRejectedAfterGoAwayDeadline() =
        virtualTest {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                server.session.headerDeadlineAfterGoAway = HEAD_DEADLINE
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val frame = raw.headers(st.id, GET)
                st.output.writeFully(frame, 0, frame.size / 2)
                st.output.flush()
                awaitCondition("the request stream read") { server.session.maxRequestId >= st.id }
                server.goAway()
                val from = elapsed
                // the stream is reset with H3_REQUEST_REJECTED (it was not processed: RFC 9114 section 5.2), and then the
                // connection, idle, closes
                val e = runCatching { st.input.readAllBytes() }.exceptionOrNull()
                assertEquals(HEAD_DEADLINE, elapsed - from)
                val reset = generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Reset>().firstOrNull()
                assertEquals(Http3ErrorCode.REQUEST_REJECTED, reset?.code, "the stream's end: $e")
                server.closed.await()
                assertEquals(HEAD_DEADLINE + FALLBACK, elapsed - from)
            }
        }

    /**
     * A server with WebTransport on reads a stream's first frame type before it knows whether the stream is a request.
     * The client's streams 0 and 4, as with stream 0's first packet lost: the transport hands out both, 4 is answered,
     * and 0 waits for its first byte. Returns the raw client, its stream 0 and the server.
     */
    private suspend fun CoroutineScope.unstartedStreamZero(q: QuicPair): Triple<RawPeer, QuicStream, Http3Connection> {
        val (c, s) = q.connect(H3Fixtures.quic)
        val server = Http3Connection.server(s, wtOn)
        val session = server.session
        val raw = RawPeer(c)
        raw.openControl(wtClientSettings)
        val zero = c.openBidi() // nothing of it leaves yet
        val four = c.openBidi()
        four.output.writeFully(raw.headers(four.id, GET))
        four.output.flushAndClose()
        val r = withTimeout(PROMPT) { server.acceptRequest() }
        assertEquals(4L, r.streamId)
        r.respond(200).finish()
        four.input.readAllBytes()
        awaitCondition("stream 0 handed out with its first byte still to come") {
            withContext(session.dispatcher) { session.requestOpenWithoutHeaders(0) }
        }
        // the response fits one packet, whose acknowledgment may wait for a second one (RFC 9000 section 13.2.1)
        awaitCondition("the answered request settled", MAX_ACK_DELAY + PROMPT) {
            withContext(session.dispatcher) { session.settling == 0 && session.activeRequestsForTest.value == 0 }
        }
        return Triple(raw, zero, server)
    }

    /**
     * RFC 9114 section 5.2: requests on streams below the final GOAWAY id "might still be completed successfully", and the
     * server closes only once they are. A stream below that id that the transport handed out before any of its bytes
     * arrived (its first packet lost, a later stream's delivered) may still bring a request: it keeps the idle close
     * away, and its request, when the retransmission comes, is served. Counted only from its first byte, as before, the
     * connection was closed under it, and the client could not tell whether the request had been processed.
     */
    @Test fun negative_anUnstartedStreamBelowTheGoAwayIdKeepsTheIdleCloseAway() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (raw, zero, server) = unstartedStreamZero(q)
                val session = server.session
                server.goAway()
                assertEquals(8L, withContext(session.dispatcher) { session.goAwaySentId })
                assertFalse(
                    withContext(session.dispatcher) { session.idleAfterGoAway() },
                    "stream 0 is below the GOAWAY id and may still bring a request",
                )
                pass(FALLBACK * 2) // short of the header deadline
                zero.output.writeFully(raw.headers(zero.id, GET))
                zero.output.flushAndClose()
                val late = withTimeout(PROMPT) { server.acceptRequest() }
                assertEquals(0L, late.streamId)
                late.respond(200).finish()
                assertEquals("200", readHeaders(zero)[":status"])
                // and with nothing left in flight the server closes
                val answered = elapsed
                assertEquals(Http3ErrorCode.NO_ERROR, peerSawClose(raw.quic))
                val after = elapsed - answered
                assertTrue(after in FALLBACK..FALLBACK + MAX_ACK_DELAY, "the response's acknowledgment, then the fallback: $after")
            }
        }

    /**
     * Such a stream does not hold the connection for good: at the header deadline after GOAWAY it is rejected like a
     * request whose HEADERS are incomplete (H3_REQUEST_REJECTED: nothing of it was processed, RFC 9114 section 4.1.1),
     * and the idle close follows.
     */
    @Test fun negative_anUnstartedStreamBelowTheGoAwayIdIsRejectedAtTheHeaderDeadline() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (raw, zero, server) = unstartedStreamZero(q)
                val session = server.session
                session.headerDeadlineAfterGoAway = HEAD_DEADLINE
                server.goAway()
                val from = elapsed
                assertEquals(Http3ErrorCode.REQUEST_REJECTED, zero.awaitSendStopped())
                assertEquals(HEAD_DEADLINE, elapsed - from)
                assertEquals(Http3ErrorCode.NO_ERROR, peerSawClose(raw.quic))
                assertEquals(HEAD_DEADLINE + FALLBACK, elapsed - from)
            }
        }

    /** A stream at or above the final GOAWAY id will be rejected whatever it brings: it does not hold the idle close. */
    @Test fun negative_anUnstartedStreamAboveTheGoAwayIdDoesNotHoldTheIdleClose() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val session = server.session
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                c.openBidi() // stream 0: never used
                val four = c.openBidi()
                // only the frame type's first byte of a two-byte variable-length integer: handed out, its type not yet read
                four.output.writeFully(byteArrayOf(0x40))
                four.output.flush()
                awaitCondition("streams 0 and 4 handed out") { withContext(session.dispatcher) { session.requestOpenWithoutHeaders(4) } }
                server.goAway()
                val from = elapsed
                assertEquals(0L, withContext(session.dispatcher) { session.goAwaySentId }, "no request was ever read")
                assertTrue(withContext(session.dispatcher) { session.idleAfterGoAway() })
                assertEquals(Http3ErrorCode.NO_ERROR, peerSawClose(c))
                assertEquals(FALLBACK, elapsed - from)
            }
        }

    @Test fun inFlightRequestsCompleteBeforeIdleClose() =
        virtualTest {
            H3Pair.open().useScoped { p ->
                val accepted = CompletableDeferred<Unit>()
                val finalGoAwaySent = CompletableDeferred<Unit>()
                val serving =
                    launch {
                        val r = p.server.acceptRequest()
                        accepted.complete(Unit)
                        // answered only once the final GOAWAY went out: the request is in flight through both phases
                        finalGoAwaySent.await()
                        val w = r.respond(200)
                        w.output.writeFully("late".encodeToByteArray())
                        w.finish()
                    }
                val resp = async { p.client.request(get()) }
                withTimeout(PROMPT) { accepted.await() } // the request reached the server before its GOAWAY
                p.server.goAway()
                assertEquals(4L, withContext(p.server.session.dispatcher) { p.server.session.goAwaySentId }, "the final GOAWAY covers it")
                pass(FALLBACK * 2)
                assertFalse(p.server.closed.isCompleted, "the unanswered request keeps the connection open")
                finalGoAwaySent.complete(Unit)
                assertEquals(
                    "late",
                    resp
                        .await()
                        .body
                        .readAllBytes()
                        .decodeToString(),
                )
                serving.join()
                withTimeout(PROMPT) { p.client.closed.await() }
            }
        }
}

class GlitchLimiterTest {
    @Test fun exhaustsAt1001() {
        val g = GlitchLimiter()
        repeat(1000) { assertTrue(g.spend(0)) }
        assertFalse(g.spend(0))
    }

    @Test fun refills33PerSecond() {
        val g = GlitchLimiter()
        repeat(1000) { g.spend(0) }
        repeat(33) { assertTrue(g.spend(1_000_000_000)) }
        assertFalse(g.spend(1_000_000_000))
        assertTrue(g.spend(2_000_000_000))
    }

    @Test fun unknownControlFramesFloodClosesExcessiveLoad() =
        virtualTest {
            KslLoader.ensureLoaded()
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                raw.control.output.writeFully(
                    ByteArray(0).let {
                        var b = it
                        repeat(100) {
                            // unknown types that are not reserved (0x22..0x3f): a few GREASE frames cost nothing (ConnectionTest.aFewGreaseFramesOnTheControlStreamAreFree)
                            b +=
                                raw.frame(0x22L + (it % 0x1e), ByteArray(0))
                        }
                        b
                    },
                )
                // a frame after them that the session counts: read only once all 100 were read and paid for (the control
                // stream is read in order, and a bucket that ran dry ends its reader there)
                raw.control.output.writeFully(
                    raw.frame(FrameType.PRIORITY_UPDATE_REQUEST, ControlFrames.priorityUpdatePayload(0, "u=1")),
                )
                raw.control.output.flush()
                awaitCondition("the control frame after the 100 unknown ones read") {
                    withContext(server.session.dispatcher) { server.session.priorityUpdatesForTest } == 1
                }
                assertFalse(server.closed.isCompleted)
                raw.control.output.writeFully(
                    ByteArray(0).let {
                        var b = it
                        repeat(1000) { b += raw.frame(0x22, ByteArray(0)) }
                        b
                    },
                )
                peerMayHaveClosed { raw.control.output.flush() }
                assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, peerSawClose(c))
            }
        }
}
