// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.qpack.entrySize
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.beforeNextLook
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.ContinuationInterceptor
import kotlin.test.BeforeTest
import kotlin.test.Ignore
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

internal fun get(
    path: String = "/",
    headers: Http3Headers = Http3Headers.Empty,
) = http3Request("GET", "server.test", path) {
    this.headers = headers
}

class RequestTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * A caller cancelled just as `request` returns (withContext drops the finished result) abandons the stream with
     * STOP_SENDING instead of leaving it open, holding flow-control credit until the connection ends.
     */
    @Test fun aCallerCancelledAsTheRequestReturnsAbandonsTheStream() =
        h3Test {
            H3Pair.open().use { p ->
                val serverDone =
                    async {
                        val r = p.server.acceptRequest()
                        val w = r.respond(200)
                        // the client never reads: the writes stall at its window unless it stops the stream
                        runCatching {
                            repeat(10_000) {
                                w.output.writeFully(ByteArray(1024))
                                w.output.flush()
                            }
                        }.exceptionOrNull()
                    }
                lateinit var call: kotlinx.coroutines.Job
                p.client.session.afterRequestForTest = { call.cancel() }
                call = launch { p.client.request(get()) }
                call.join()
                val failure = withTimeout(10.seconds) { serverDone.await() }
                assertTrue(failure != null, "the server's writes ended: the client stopped the abandoned stream")
            }
        }

    /**
     * A caller cancelled as the transport hands its request stream over (the stream is opened, nothing of the request sent
     * yet) ends that stream in both directions instead of leaving it open, holding a stream of the peer's limit and its
     * flow-control credit until the connection ends. RFC 9114 section 4.1.1: a cancellation "resets the sending parts of
     * streams and aborts reading on the receiving parts of streams", with H3_REQUEST_CANCELLED.
     */
    @Test fun aCallerCancelledAsItsStreamOpensEndsTheStream() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val opened = CompletableDeferred<io.kuicksilver.quic.QuicStream>()
                lateinit var call: kotlinx.coroutines.Job
                client.session.requestStreamOpenedForTest = { st ->
                    opened.complete(st)
                    call.cancel()
                }
                try {
                    call = launch { client.request(get()) }
                    call.join()
                } finally {
                    client.session.requestStreamOpenedForTest = null
                }
                val ours = withTimeout(10.seconds) { opened.await() }
                assertTrue(ours.output.isClosedForWrite, "the stream the cancelled caller never got is reset")
                // the server's end of it
                val theirs = withTimeout(10.seconds) { s.acceptBidi() }
                assertEquals(ours.id, theirs.id)
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, awaitOutputStopped(theirs), "STOP_SENDING")
                val e = withTimeout(10.seconds) { runCatching { theirs.input.readAllBytes() } }.exceptionOrNull()
                val reset = generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Reset>().firstOrNull()
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, assertNotNull(reset, "RESET_STREAM, not $e").code)
            }
        }

    @Test fun getRoundTrip() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    val r = p.server.acceptRequest()
                    assertEquals("GET", r.method)
                    assertEquals("/hello", r.path)
                    assertEquals("server.test", r.authority)
                    val w = r.respond(200, Http3Headers.of("content-type" to "text/plain"))
                    w.output.writeStringUtf8("hello")
                    w.finish()
                }
                val resp = p.client.request(get("/hello"))
                assertEquals(200, resp.status)
                assertEquals("text/plain", resp.headers["content-type"])
                assertEquals("hello", resp.body.readAllBytes().decodeToString())
                assertNull(resp.trailers.await())
            }
        }

    /** `Http3Response.bodyReceived`: the whole response arrived (its FIN), before the application read any of it. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun receivedCompletesAtTheFinBeforeTheBodyIsRead() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    val w = p.server.acceptRequest().respond(200)
                    w.output.writeStringUtf8("hello")
                    w.finish()
                }
                val resp = p.client.request(get("/hello"))
                val received = assertNotNull(resp.bodyReceived)
                withTimeout(10.seconds) { received.await() }
                assertEquals("hello", resp.body.readAllBytes().decodeToString(), "the body is still all there")
            }
        }

    /**
     * `bodyReceived` follows the stream's "Data Recvd" state (RFC 9000 section 3.2), not the hand-over to the body: a 4 MiB
     * response the application has not read at all is whole locally (the windows let it all in), while most of it still
     * waits behind the body channel.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun bodyReceivedCompletesBeforeAReaderTookTheBody() =
        h3Test {
            val big = 4 * 1024 * 1024
            val windows =
                quicConfig {
                    flowControl { initialStreamWindow = 8L * 1024 * 1024 }
                    flowControl { maxStreamWindow = 8L * 1024 * 1024 }
                    flowControl { initialConnectionWindow = 16L * 1024 * 1024 }
                    flowControl { maxConnectionWindow = 16L * 1024 * 1024 }
                }
            H3Pair.open(clientQuic = windows).useScoped { p ->
                launch {
                    val w = p.server.acceptRequest().respond(200)
                    w.output.writeFully(ByteArray(big) { 7 })
                    w.finish()
                }
                val resp = p.client.request(get("/big"))
                withTimeout(20.seconds) { assertNotNull(resp.bodyReceived).await() }
                assertEquals(big, resp.body.readAllBytes().size, "all of it is read afterwards")
            }
        }

    /** `bodyReceived` fails with the body when the stream is reset before its end. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_receivedFailsWithAResetBody() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val partRead = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    val w = r.respond(200)
                    w.output.writeStringUtf8("he")
                    w.output.flush()
                    partRead.await() // the response head is in: the reset fails the body, not the request
                    r.reset(Http3ErrorCode.INTERNAL_ERROR)
                }
                val resp = p.client.request(get("/hello"))
                val two = ByteArray(2)
                var got = 0
                while (got < 2) {
                    val r = resp.body.readAvailable(two, got, 2 - got)
                    assertTrue(r >= 0, "the body ended early")
                    got += r
                }
                partRead.complete(Unit)
                val received = assertNotNull(resp.bodyReceived)
                // the timeout is outside: a `bodyReceived` that never completes is not one that failed
                val e = withTimeout(10.seconds) { runCatching { received.await() } }.exceptionOrNull()
                val reset = generateSequence(e) { it.cause }.filterIsInstance<Http3Exception.Protocol>().firstOrNull()
                assertEquals(Http3ErrorCode.INTERNAL_ERROR, assertNotNull(reset, "the server's reset, not $e").h3Code)
                assertEquals(Initiator.Peer, reset.initiator)
            }
        }

    /**
     * A request body is never buffered without bound: the application's writer is held back by the peer's flow control
     * through every stage between the two applications (its channel, the DATA pump, the transport's send buffer and the
     * stream's window, the server's body channel). What the writer has handed over and the server's application has not
     * read yet stays within what those stages hold, a few megabytes, all through a 24 MiB upload; a stage that buffered
     * everything would let the writer finish while the server had read almost nothing. The content arrives intact.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun postBodyBackpressure() =
        virtualTest {
            val piece = ByteArray(64 * 1024) { (it % 251).toByte() }
            val pieces = 384 // 24 MiB
            val offered = kotlin.concurrent.atomics.AtomicLong(0)
            val read = kotlin.concurrent.atomics.AtomicLong(0)
            val mostOutstanding = kotlin.concurrent.atomics.AtomicLong(0)
            H3Pair.open().useScoped { p ->
                val open = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    open.await() // reads nothing until the writer is as far ahead as it gets
                    val buf = ByteArray(piece.size)
                    var total = 0L
                    var intact = true
                    while (true) {
                        val n = r.body.readAvailable(buf, 0, buf.size)
                        if (n < 0) break
                        for (i in 0 until n) if (buf[i] != piece[((total + i) % piece.size).toInt()]) intact = false
                        total += n
                        read.store(total)
                    }
                    r.respond(200, Http3Headers.of("x-received" to total.toString(), "x-intact" to intact.toString())).finish()
                }
                val body = ByteChannel()
                launch {
                    repeat(pieces) {
                        body.writeFully(piece)
                        val outstanding = offered.addAndFetch(piece.size.toLong()) - read.load()
                        if (outstanding > mostOutstanding.load()) mostOutstanding.store(outstanding)
                    }
                    body.flushAndClose()
                }
                val response = async { p.client.request(http3Request("POST", "server.test", "/upload") { this.body = body }) }
                pass(1.seconds)
                val ahead = offered.load()
                assertTrue(ahead in 1..16L * 1024 * 1024, "the writer was $ahead bytes ahead of a server that reads nothing")
                pass(1.seconds)
                assertEquals(ahead, offered.load(), "the writer went on")
                open.complete(Unit)
                val resp = response.await()
                assertEquals((pieces.toLong() * piece.size).toString(), resp.headers["x-received"])
                assertEquals("true", resp.headers["x-intact"])
                // the stream's window (up to 6 MiB), the two body channels and the pumps' chunks: well under 16 MiB, and
                // far from the 24 MiB a writer that was never held back would have outstanding
                val bound = 16L * 1024 * 1024
                assertTrue(mostOutstanding.load() <= bound, "the writer was ${mostOutstanding.load()} bytes ahead of the server's reader")
            }
        }

    @Test fun trailersBothWays() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    val r = p.server.acceptRequest()
                    assertEquals("ping", r.body.readAllBytes().decodeToString())
                    assertEquals("c1", r.trailers.await()?.get("x-checksum"))
                    val w = r.respond(200)
                    w.output.writeStringUtf8("pong")
                    w.finish(Http3Headers.of("x-checksum" to "s1"))
                }
                val resp =
                    p.client.request(
                        http3Request("POST", "server.test", "/") {
                            body = ByteReadChannel("ping")
                            trailers = {
                                Http3Headers.of("x-checksum" to "c1")
                            }
                        },
                    )
                assertEquals("pong", resp.body.readAllBytes().decodeToString())
                assertEquals("s1", resp.trailers.await()?.get("x-checksum"))
            }
        }

    @Test fun informational103ThenFinal() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val server =
                    launch {
                        val r = p.server.acceptRequest()
                        r.sendInformational(
                            103,
                            Http3Headers.of("link" to "</style.css>; rel=preload"),
                        )
                        r.respond(204).finish()
                    }
                val hints = ArrayList<Pair<Int, String?>>()
                val resp =
                    p.client.request(
                        http3Request("GET", "server.test", "/") {
                            onInformational = { s, h ->
                                hints +=
                                    s to h["link"]
                            }
                        },
                    )
                assertEquals(listOf<Pair<Int, String?>>(103 to "</style.css>; rel=preload"), hints)
                assertEquals(204, resp.status)
                server.join() // the 204 arrives before finish() returns: closing earlier races the server's FIN
            }
        }

    /** A slow `onInformational` must not stall the connection: it runs on the caller's dispatcher, not the session's. */
    @Test fun onInformationalRunsOffConnectionDispatcher() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val server =
                    launch {
                        val r = p.server.acceptRequest()
                        r.sendInformational(103, Http3Headers.of("link" to "</a.css>; rel=preload"))
                        r.respond(204).finish()
                    }
                var seen: Any? = null
                p.client.request(
                    http3Request("GET", "server.test", "/") {
                        onInformational = { _, _ ->
                            seen = currentCoroutineContext()[ContinuationInterceptor]
                        }
                    },
                )
                server.join()
                assertNotNull(seen)
                assertNotSame<Any?>(p.client.session.dispatcher, seen)
            }
        }

    /** The request's `trailers` callback runs on the caller's dispatcher, not the session's. */
    @Test fun trailersCallbackRunsOffConnectionDispatcher() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val server =
                    launch {
                        val r = p.server.acceptRequest()
                        r.body.readAllBytes()
                        assertEquals("c1", r.trailers.await()?.get("x-checksum"))
                        r.respond(204).finish()
                    }
                var seen: Any? = null
                val resp =
                    p.client.request(
                        http3Request("POST", "server.test", "/") {
                            body = ByteReadChannel("ping")
                            trailers = {
                                seen = currentCoroutineContext()[ContinuationInterceptor]
                                Http3Headers.of("x-checksum" to "c1")
                            }
                        },
                    )
                assertEquals(204, resp.status)
                server.join()
                assertNotNull(seen)
                assertNotSame<Any?>(p.client.session.dispatcher, seen)
            }
        }

    /**
     * RFC 9110 section 15.2: "A client MUST be able to parse one or more 1xx responses received prior to a final response,
     * even if the client does not expect one". Two hundred 103s reach `onInformational` and the final response follows.
     */
    @Test fun manyInformationalResponsesAreAccepted() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val server =
                    launch {
                        val r = p.server.acceptRequest()
                        repeat(200) { r.sendInformational(103, Http3Headers.of("link" to "</s$it.css>; rel=preload")) }
                        r.respond(200).finish()
                    }
                var seen = 0
                val resp = p.client.request(http3Request("GET", "server.test", "/") { onInformational = { _, _ -> seen++ } })
                assertEquals(200, resp.status)
                assertEquals(200, seen)
                server.join()
            }
        }

    /**
     * Endless 1xx: the interim responses of one request may hold `maxFieldSectionSize` (64 KiB) of decoded fields in all
     * (RFC 9114 section 4.2.2 sizes); past that the request fails with H3_EXCESSIVE_LOAD, its stream is reset and stopped,
     * and the connection lives on. It is that byte budget which ends them, not a count: every interim response that fits
     * reaches `onInformational` (60 of these 1078-byte ones; the count limit of 5 before 0.2.1 stopped at 5).
     */
    @Test fun negative_endlessInformationalIsExcessiveLoad() =
        h3Test {
            H3Pair.open().useScoped { p ->
                var sent = 0
                val server =
                    launch {
                        val r = p.server.acceptRequest()
                        runCatching {
                            while (sent < 10_000) {
                                r.sendInformational(103, Http3Headers.of("link" to "x".repeat(1000)))
                                sent++
                            }
                        }
                        p.server
                            .acceptRequest()
                            .respond(200)
                            .finish()
                    }
                var seen = 0
                val e =
                    assertFailsWith<Http3Exception.Protocol> {
                        p.client.request(http3Request("GET", "server.test", "/") { onInformational = { _, _ -> seen++ } })
                    }
                assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, e.h3Code)
                val perInterim = entrySize(":status", "103") + entrySize("link", "x".repeat(1000))
                assertEquals(1078L, perInterim)
                assertEquals(Http3Settings.Default.maxFieldSectionSize / perInterim, seen.toLong(), "1xx within the byte budget")
                assertEquals(200, p.client.request(get()).status) // the connection lives on
                server.join()
                assertTrue(sent < 10_000, "the client stopped the stream: the server's sends failed after $sent")
            }
        }

    @Test fun contentLengthMismatchIsMessageError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                st.output.writeFully(
                    raw.headers(
                        st.id,
                        listOf(
                            ":method" to "POST",
                            ":scheme" to "https",
                            ":authority" to "a",
                            ":path" to "/",
                            "content-length" to "10",
                        ),
                    ) +
                        raw.data(ByteArray(4)),
                )
                peerMayHaveClosed { st.output.flushAndClose() }
                val r = server.acceptRequest()
                val e = assertFailsWith<Http3Exception.MessageError> { r.body.readAllBytes() }
                assertEquals(st.id, e.streamId)
                assertTrue(!server.closed.isCompleted)
            }
        }

    @Test fun malformedRequestResetsStreamOnly() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val bad = c.openBidi()
                bad.output.writeFully(
                    raw.headers(
                        bad.id,
                        listOf(
                            ":method" to "GET",
                            ":scheme" to "https",
                            ":authority" to "a",
                        ),
                    ),
                )
                peerMayHaveClosed { bad.output.flushAndClose() } // no :path
                val e = assertFailsWith<QuicException.StreamError.Reset> { bad.input.readAllBytes() }
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, e.code)
                val good = c.openBidi()
                good.output.writeFully(raw.headers(good.id, GET))
                good.output.flushAndClose()
                val r = server.acceptRequest()
                assertEquals(good.id, r.streamId)
                r.respond(200).finish()
            }
        }

    /**
     * RFC 9114 section 10.3: a control character other than HTAB in a field value (here 0x01 in a regular field and
     * 0x7F in :path) makes the request malformed: a stream error H3_MESSAGE_ERROR, the connection stays up.
     */
    @Test fun controlCharInRequestFieldIsMessageError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                for (fields in listOf(GET + ("x-a" to "a\u0001b"), GET.dropLast(1) + (":path" to "/a\u007f"))) {
                    val bad = c.openBidi()
                    bad.output.writeFully(raw.headers(bad.id, fields))
                    peerMayHaveClosed { bad.output.flushAndClose() }
                    val e = assertFailsWith<QuicException.StreamError.Reset> { bad.input.readAllBytes() }
                    assertEquals(Http3ErrorCode.MESSAGE_ERROR, e.code, "$fields")
                }
                val good = c.openBidi()
                good.output.writeFully(raw.headers(good.id, GET))
                good.output.flushAndClose()
                val r = server.acceptRequest()
                assertEquals(good.id, r.streamId)
                r.respond(200).finish()
            }
        }

    @Test fun unknownFramesSkippedOnRequestStream() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                st.output.writeFully(
                    raw.frame(0x21, ByteArray(3000)) +
                        raw.headers(
                            st.id,
                            GET.map {
                                if (it.first ==
                                    ":method"
                                ) {
                                    it.first to "POST"
                                } else {
                                    it
                                }
                            },
                        ) +
                        raw.frame(0x40, ByteArray(10)) +
                        raw.data("abc".encodeToByteArray()) +
                        raw.frame(FrameType.grease(7), ByteArray(0)),
                )
                st.output.flushAndClose()
                val r = server.acceptRequest()
                assertEquals("abc", r.body.readAllBytes().decodeToString())
            }
        }

    /** RFC 9114 section 7.2.8 / 8.1: unknown frames are skipped, but a flood of them is useless work that spends glitch tokens. */
    @Test fun unknownFramesOnRequestStreamSpendGlitchTokens() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                // the bucket's clock stands still: one frame beyond its 1000 tokens empties it, however slowly they are read
                Http3Connection.server(s).session.glitchClock = { 0L }
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val one = raw.frame(0x22, ByteArray(0)) // unknown, not a reserved (GREASE) type
                val flood = ByteArray(one.size * 1001)
                for (i in 0 until 1001) one.copyInto(flood, i * one.size)
                // the close may land while the flood is still being flushed: that is the outcome under test
                runCatching {
                    st.output.writeFully(flood)
                    st.output.flush()
                }
                assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, peerSawClose(c))
            }
        }

    /**
     * Reserved frame types (0x1f * N + 0x21, RFC 9114 section 7.2.8) are GREASE a peer is meant to send: the first
     * [RequestFrames.FREE_USELESS_FRAMES] of a stream cost no glitch token, and the bucket takes 1000 more (a flood of them
     * is `HeaderLimitsTest.negative_greaseFloodOnARequestStreamIsExcessiveLoad`).
     */
    @Test fun aFewGreaseFramesOnRequestStreamsAreFree() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                server.session.glitchClock = { 0L } // no refill: exactly 1000 tokens
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val flood =
                    (0 until RequestFrames.FREE_USELESS_FRAMES + 1000)
                        .map {
                            raw.frame(
                                io.kuicksilver.http3.frame.FrameType
                                    .grease(it.toLong()),
                                ByteArray(0),
                            )
                        }.reduce { a, b -> a + b }
                st.output.writeFully(flood + raw.headers(st.id, GET))
                st.output.flushAndClose()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                r.respond(204).finish()
                assertTrue(st.input.readAllBytes().isNotEmpty())
                assertTrue(!server.closed.isCompleted, "GREASE frames closed the connection")
            }
        }

    /** RFC 9114 section 4.1.2 / RFC 9110 sections 9.3.2, 15.3.5, 15.4.5: DATA on a response that has no content is malformed. */
    private suspend fun CoroutineScope.dataOnBodilessResponseIsMessageError(
        method: String,
        status: Int,
    ) {
        QuicPair.open().useScoped { q ->
            val (c, s) = q.connect()
            val client = Http3Connection.client(c)
            val raw = RawPeer(s)
            raw.openControl()
            client.peerSettings.filterNotNull().first()
            val served =
                async {
                    val st = s.acceptBidi()
                    // the client stops the stream as soon as it sees the DATA; on a fast host that lands before this close returns
                    peerMayHaveClosed {
                        st.output.writeFully(
                            raw.headers(st.id, listOf(":status" to status.toString())) + raw.data("hello".encodeToByteArray()),
                        )
                        st.output.flushAndClose()
                    }
                    st
                }
            val resp = client.request(http3Request(method, "server.test", "/"))
            assertEquals(status, resp.status)
            val e = assertFailsWith<Http3Exception.MessageError> { resp.body.readAllBytes() }
            assertEquals(served.await().id, e.streamId)
            assertTrue(!client.closed.isCompleted, "a stream error, not a connection error")
        }
    }

    /**
     * RFC 9114 section 4.1.2: a response stream that ends without HEADERS carries no :status, a malformed response: a
     * stream error H3_MESSAGE_ERROR (H3_REQUEST_INCOMPLETE, section 8.1, is about the client's request stream).
     */
    @Test fun responseStreamEndingWithoutHeadersIsMessageError() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                client.peerSettings.filterNotNull().first()
                val served =
                    async {
                        val st = s.acceptBidi()
                        peerMayHaveClosed { st.output.flushAndClose() } // FIN, no frame at all
                        st
                    }
                val e = assertFailsWith<Http3Exception.MessageError> { client.request(get("/")) }
                assertEquals(served.await().id, e.streamId)
                assertTrue(!client.closed.isCompleted, "a stream error, not a connection error")
            }
        }

    @Test fun dataInHeadResponseIsMessageError() = h3Test { dataOnBodilessResponseIsMessageError("HEAD", 200) }

    @Test fun dataIn204ResponseIsMessageError() = h3Test { dataOnBodilessResponseIsMessageError("GET", 204) }

    @Test fun dataIn304ResponseIsMessageError() = h3Test { dataOnBodilessResponseIsMessageError("GET", 304) }

    @Test fun cancelledRequestStopsStreamAndConnectionSurvives() =
        virtualTest {
            H3Pair.open().useScoped { p ->
                val streamGone = CompletableDeferred<Throwable>()
                launch {
                    val r = p.server.acceptRequest()
                    val w = r.respond(200)
                    try {
                        while (true) {
                            w.output.writeFully(ByteArray(16_384))
                            w.output.flush()
                            delay(5)
                        }
                    } catch (
                        e: Throwable,
                    ) {
                        streamGone.complete(e)
                    }
                }
                val resp = p.client.request(get("/stream"))
                assertNull(withTimeoutOrNull(100.milliseconds) { resp.body.readAllBytes() }) // the caller times out mid-body
                resp.cancel()
                // the handler writes every 5 ms: the stop may come during one pause and show at the write after the next
                val e = withTimeout(10.milliseconds + PROMPT) { streamGone.await() }
                assertEquals(
                    Http3ErrorCode.REQUEST_CANCELLED,
                    generateSequence(e) {
                        it.cause
                    }.filterIsInstance<Http3Exception.Protocol>().firstOrNull()?.h3Code,
                    "got ${generateSequence(e) { it.cause }.toList()}",
                )
                val next =
                    launch {
                        val r = p.server.acceptRequest()
                        r.respond(200).finish()
                    }
                assertEquals(200, p.client.request(get("/next")).status)
                next.join()
            }
        }

    @Test fun requestCoroutineCancelledResetsStream() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val serverSaw = CompletableDeferred<Throwable>()
                val serverReading = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    try {
                        r.body.readFully(ByteArray(100), 0, 100)
                        serverReading.complete(Unit)
                        r.body.readAllBytes()
                        awaitCancellation() // unreachable: the body never ends cleanly
                    } catch (
                        e: Throwable,
                    ) {
                        serverSaw.complete(e)
                    }
                }
                val body = ByteChannel()
                val job =
                    async {
                        p.client.request(
                            http3Request("POST", "server.test", "/") {
                                this.body = body
                            },
                        )
                    }
                body.writeFully(ByteArray(100))
                body.flush()
                // cancelled once the server's application holds the request and its first bytes, not after a fixed wait
                withTimeout(5.seconds) { serverReading.await() }
                job.cancel()
                val e = withTimeout(5.seconds) { serverSaw.await() }
                assertEquals(
                    Http3ErrorCode.REQUEST_CANCELLED,
                    generateSequence(e) { it.cause }.filterIsInstance<Http3Exception.Protocol>().first().h3Code,
                )
            }
        }

    /** RFC 9114 section 4.1.2 / RFC 9110 section 8.6: a non-numeric or conflicting content-length is malformed; identical repeats collapse to one. */
    @Test fun invalidOrConflictingContentLengthIsMessageError() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()

                suspend fun post(vararg lengths: String): QuicException.StreamError.Reset? {
                    val st = c.openBidi()
                    st.output.writeFully(
                        raw.headers(
                            st.id,
                            listOf(":method" to "POST", ":scheme" to "https", ":authority" to "a", ":path" to "/") +
                                lengths.map { "content-length" to it },
                        ),
                    )
                    peerMayHaveClosed {
                        st.output.writeFully(raw.data(byteArrayOf(1, 2, 3, 4)))
                        st.output.flushAndClose()
                    } // the server may stop the stream on the HEADERS alone
                    return runCatching { st.input.readAllBytes() }.exceptionOrNull() as? QuicException.StreamError.Reset
                }
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, post("abc")?.code, "non-numeric content-length")
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, post("abc", "4")?.code, "one invalid value among several")
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, post("1", "4")?.code, "conflicting values")
                launch {
                    val r = server.acceptRequest()
                    assertEquals(
                        1,
                        r.headers.fields.count { it.first == "content-length" },
                        "repeated identical values collapse: ${r.headers.fields}",
                    )
                    assertEquals(4, r.body.readAllBytes().size)
                    r.respond(200).finish()
                }
                assertNull(post("4", "4"), "identical repeats are accepted")
            }
        }

    /** RFC 9114 section 4.1.2: a response to HEAD may carry a content-length without a body. */
    @Test fun headResponseWithContentLength() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    val r = p.server.acceptRequest()
                    assertEquals("HEAD", r.method)
                    r
                        .respond(
                            200,
                            Http3Headers.of("content-length" to "5"),
                        ).finish()
                }
                val resp = p.client.request(http3Request("HEAD", "server.test", "/"))
                assertEquals(200, resp.status)
                assertEquals("5", resp.headers["content-length"])
                assertEquals(0, resp.body.readAllBytes().size)
                assertNull(resp.trailers.await())
            }
        }

    /**
     * A response field the validator rejects must not leave the stream half-open: the stream is reset and the client sees
     * an error. Trailing whitespace, and (RFC 9114 section 10.3) a control character other than HTAB.
     */
    @Test fun invalidResponseFieldResetsStream() =
        h3Test {
            for (value in listOf("v ", "a\u001bb")) {
                H3Pair.open().useScoped { p ->
                    launch {
                        val r = p.server.acceptRequest()
                        assertFailsWith<IllegalArgumentException> {
                            r.respond(
                                200,
                                Http3Headers.of("x-a" to value),
                            )
                        }
                        assertFailsWith<IllegalStateException> { r.respond(200) }
                    } // the stream was reset: the request is over
                    val e =
                        withTimeoutOrNull(3.seconds) {
                            runCatching {
                                p.client
                                    .request(get("/"))
                                    .body
                                    .readAllBytes()
                            }.exceptionOrNull()
                        }
                    assertIs<Http3Exception>(e, "the client sees the reset instead of hanging: $e")
                    // RFC 9114 section 4.1.1: a response abandoned after partial processing is H3_REQUEST_CANCELLED
                    assertEquals(Http3ErrorCode.REQUEST_CANCELLED, assertIs<Http3Exception.Protocol>(e).h3Code)
                }
            }
        }

    /**
     * RFC 9110 section 8.6: "A server MUST NOT send a Content-Length header field in any response with a status code of
     * 1xx (Informational) or 204 (No Content)", and section 9.3.6: none in a 2xx to CONNECT. Such a head is refused
     * locally with IllegalArgumentException (a final one also resets the stream).
     */
    @Test fun negative_contentLengthWhereNoneIsAllowedIsRefused() =
        h3Test {
            val cl = Http3Headers.of("content-length" to "0")
            H3Pair.open().useScoped { p ->
                launch {
                    val r = p.server.acceptRequest()
                    assertFailsWith<IllegalArgumentException> { r.sendInformational(103, cl) }
                    assertFailsWith<IllegalArgumentException> { r.respond(204, cl) }
                }
                val e =
                    withTimeoutOrNull(3.seconds) {
                        runCatching {
                            p.client
                                .request(get("/"))
                                .body
                                .readAllBytes()
                        }.exceptionOrNull()
                    }
                assertIs<Http3Exception>(e, "the client sees the reset: $e")
            }
            H3Pair.open(serverSettings = http3Settings { enableConnectProtocol = true }).useScoped { p ->
                launch { assertFailsWith<IllegalArgumentException> { p.server.acceptRequest().acceptConnect(cl) } }
                val e = withTimeoutOrNull(3.seconds) { runCatching { p.client.connect(get("/"), "test-tunnel") }.exceptionOrNull() }
                assertIs<Http3Exception>(e, "the client sees the reset: $e")
            }
        }

    /**
     * RFC 9110 section 15.3.6: "a server MUST NOT generate content in a 205 response". What the application writes for one
     * is dropped, as for a 204 or 304, and a head that announces content is refused; `content-length: 0` says it has none.
     */
    @Test fun negative_a205IsSentWithoutContent() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    for (fields in listOf(Http3Headers.Empty, Http3Headers.of("content-length" to "0"))) {
                        val w = p.server.acceptRequest().respond(205, fields)
                        w.output.writeFully("dropped".encodeToByteArray())
                        w.finish()
                    }
                    val r = p.server.acceptRequest()
                    assertFailsWith<IllegalArgumentException> { r.respond(205, Http3Headers.of("content-length" to "7")) }
                }
                repeat(2) {
                    val resp = p.client.request(get("/"))
                    assertEquals(205, resp.status)
                    assertEquals(0, resp.body.readAllBytes().size)
                }
                assertFailsWith<Http3Exception> { p.client.request(get("/")) }
            }
        }

    /**
     * RFC 9110 sections 2.2, 8.6 and RFC 9114 section 4.1.2 on what we send: a response `content-length` that is not
     * 1*DIGIT, or conflicting values, is refused; content that does not match the declared length (more, or fewer at the
     * end) is never sent as a complete message: the stream is reset with H3_REQUEST_CANCELLED and the sender's call fails.
     * The client's request body likewise.
     */
    @Test fun negative_sentContentLengthMustBeValid() =
        h3Test {
            for (cl in listOf(listOf("content-length" to "abc"), listOf("content-length" to "3", "content-length" to "4"))) {
                H3Pair.open().useScoped { p ->
                    launch { assertFailsWith<IllegalArgumentException> { p.server.acceptRequest().respond(200, Http3Headers(cl)) } }
                    val e =
                        withTimeoutOrNull(3.seconds) {
                            runCatching {
                                p.client
                                    .request(get("/"))
                                    .body
                                    .readAllBytes()
                            }.exceptionOrNull()
                        }
                    assertIs<Http3Exception>(e, "the client sees the reset: $e")
                }
            }
        }

    /** [negative_sentContentLengthMustBeValid] for a response's content. */
    @Test fun negative_responseContentMustMatchItsContentLength() =
        h3Test {
            for (content in listOf("abc", "abcdefg")) { // fewer and more than 5
                H3Pair.open().useScoped { p ->
                    launch {
                        val w = p.server.acceptRequest().respond(200, Http3Headers.of("content-length" to "5"))
                        val failure =
                            runCatching {
                                w.output.writeFully(content.encodeToByteArray())
                                w.finish()
                            }.exceptionOrNull()
                        assertIs<ContentLengthMismatch>(failure, "$content: $failure")
                    }
                    // the reset may overtake the response head (RFC 9000 section 3.2: a reset stream's data may be discarded)
                    val e =
                        withTimeoutOrNull(3.seconds) {
                            runCatching {
                                p.client
                                    .request(get("/"))
                                    .body
                                    .readAllBytes()
                            }.exceptionOrNull()
                        }
                    val reset = assertIs<Http3Exception.Protocol>(e, "$content: $e")
                    assertEquals(Http3ErrorCode.REQUEST_CANCELLED, reset.h3Code)
                }
            }
        }

    /**
     * RFC 9114 section 4.1.2: a request without a body (trailers only, or nothing) cannot carry a non-zero
     * content-length: it fails locally with IllegalArgumentException before a stream is opened.
     */
    @Test fun negative_requestWithoutBodyButContentLengthFailsLocally() =
        h3Test {
            H3Pair.open().useScoped { p ->
                for (withTrailers in listOf(false, true)) {
                    val post =
                        http3Request("POST", "server.test", "/") {
                            headers = Http3Headers.of("content-length" to "5")
                            if (withTrailers) trailers = { Http3Headers.of("x-t" to "1") }
                        }
                    assertFailsWith<IllegalArgumentException> { p.client.request(post) }
                }
                // a zero length without a body is fine
                launch {
                    p.server
                        .acceptRequest()
                        .respond(204)
                        .finish()
                }
                val zero = http3Request("POST", "server.test", "/") { headers = Http3Headers.of("content-length" to "0") }
                assertEquals(204, p.client.request(zero).status)
            }
        }

    /** [negative_sentContentLengthMustBeValid] for a request's content. */
    @Test fun negative_requestContentMustMatchItsContentLength() =
        h3Test {
            for (content in listOf("abc", "abcdefg")) {
                H3Pair.open().useScoped { p ->
                    // a request reset before its HEADERS were read never surfaces: the reader is not waited for
                    val reader =
                        launch {
                            runCatching {
                                p.server
                                    .acceptRequest()
                                    .body
                                    .readAllBytes()
                            }
                        }
                    val post =
                        io.kuicksilver.http3.http3Request("POST", "server.test", "/") {
                            headers = Http3Headers.of("content-length" to "5")
                            body =
                                io.ktor.utils.io
                                    .ByteReadChannel(content)
                        }
                    val e =
                        withTimeoutOrNull(3.seconds) {
                            runCatching {
                                p.client
                                    .request(post)
                                    .body
                                    .readAllBytes()
                            }.exceptionOrNull()
                        }
                    assertIs<ContentLengthMismatch>(e, "$content: $e")
                    reader.cancel()
                }
            }
        }

    /**
     * RFC 9114 section 4.1.1: "Clients MUST NOT use the H3_REQUEST_REJECTED error code". An application that cancels a
     * response, or resets or stops an Extended CONNECT stream, with it sends H3_REQUEST_CANCELLED instead.
     */
    @Test fun negative_clientNeverSendsRequestRejected() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl(listOf(io.kuicksilver.http3.frame.SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                val stops = kotlinx.coroutines.channels.Channel<Long>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                val resets = kotlinx.coroutines.channels.Channel<Long>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                launch {
                    repeat(2) {
                        val st = s.acceptBidi()
                        // the request's HEADERS (and nothing more yet), then a 200 that leaves the stream open
                        peerMayHaveClosed {
                            st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                            st.output.flush()
                        }
                        launch {
                            @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                            stops.send(st.awaitSendStopped() ?: error("stream ${st.id} ended without STOP_SENDING"))
                        }
                        launch {
                            val e = runCatching { st.input.readAllBytes() }.exceptionOrNull()
                            val reset = generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Reset>().firstOrNull()
                            if (reset != null) resets.send(reset.code)
                        }
                    }
                }
                val r = client.request(get())
                r.cancel(Http3ErrorCode.REQUEST_REJECTED)
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { stops.receive() })
                val tunnel = client.connect(get("/chat"), "websocket")
                tunnel.stopSending(Http3ErrorCode.REQUEST_REJECTED)
                tunnel.reset(Http3ErrorCode.REQUEST_REJECTED)
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { stops.receive() })
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { resets.receive() })
                c.close()
            }
        }

    /**
     * RFC 9220 section 3 (RFC 8441 section 4): `request()` with a `protocol` (Extended CONNECT) waits for the server's
     * SETTINGS and fails locally with IllegalArgumentException when they do not enable it; with them it goes out.
     */
    @Test fun negative_protocolNeedsTheServersConnectSetting() =
        h3Test {
            fun ext() =
                io.kuicksilver.http3.http3Request("CONNECT", "server.test", "/chat") {
                    protocol = "websocket"
                }
            H3Pair.open().useScoped { p ->
                assertFailsWith<IllegalArgumentException> { p.client.request(ext()) }
            }
            H3Pair.open(serverSettings = http3Settings { enableConnectProtocol = true }).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() }
                assertEquals(200, withTimeoutOrNull(3.seconds) { p.client.request(ext()).status })
            }
        }

    /**
     * RFC 9114 sections 4.2 and 4.3.1: a request the peer would reject as malformed (te other than trailers, a
     * connection-specific field, a method that is not a token, a path that is not absolute, userinfo in :authority, a
     * host differing from :authority) fails locally with IllegalArgumentException before a stream is opened.
     */
    @Test fun invalidOutgoingRequestFailsLocally() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val bad =
                    listOf(
                        get(headers = Http3Headers.of("te" to "gzip")),
                        get(headers = Http3Headers.of("connection" to "close")),
                        get(headers = Http3Headers.of("host" to "other.test")),
                        http3Request("GET /admin", "server.test", "/"),
                        http3Request("GET", "server.test", "a b"),
                        http3Request("GET", "server.test", "http://evil/x"),
                        http3Request("GET", "user@server.test", "/"),
                        get(headers = Http3Headers.of("x-a" to "a\u0001b")),
                        get("/a\u007f"),
                    )
                for (r in bad) {
                    val e = withTimeout(5.seconds) { runCatching { p.client.request(r) }.exceptionOrNull() }
                    assertIs<IllegalArgumentException>(e, "${r.method} ${r.path} ${r.headers.fields}: $e")
                }
                val server =
                    launch {
                        p.server
                            .acceptRequest()
                            .respond(204)
                            .finish()
                    }
                val ok = p.client.request(get(headers = Http3Headers.of("te" to "trailers")))
                assertEquals(204, ok.status)
                assertEquals(0L, ok.streamId, "a refused request opened no stream")
                server.join()
            }
        }

    /** Trailers with a connection-specific field or `te` are refused by `finish` (the stream is reset) instead of sent for the peer to reject. */
    @Test fun invalidServerTrailersFailFinish() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val resp =
                    async {
                        runCatching {
                            p.client
                                .request(get())
                                .body
                                .readAllBytes()
                        }
                    }
                val r = p.server.acceptRequest()
                val w = r.respond(200)
                w.output.writeStringUtf8("partial")
                w.output.flush()
                assertFailsWith<IllegalArgumentException> { w.finish(Http3Headers.of("connection" to "close")) }
                val body = withTimeout(5.seconds) { resp.await() }
                assertTrue(body.isFailure, "the client saw a complete body ${body.getOrNull()?.decodeToString()}")
                // RFC 9114 section 4.1.1: abandoned after partial processing
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, assertIs<Http3Exception.Protocol>(body.exceptionOrNull()).h3Code)
                // te is a request field: not in response trailers either (RFC 9110 section 10.1.4)
                val r2 =
                    async {
                        runCatching {
                            p.client
                                .request(get())
                                .body
                                .readAllBytes()
                        }
                    }
                val w2 = p.server.acceptRequest().respond(200)
                assertFailsWith<IllegalArgumentException> { w2.finish(Http3Headers.of("te" to "trailers")) }
                assertTrue(withTimeout(5.seconds) { r2.await() }.isFailure)
            }
        }

    /**
     * RFC 9110 section 6.5.1: a sender MUST NOT generate `host` (section 7.2) or `content-length` (section 8.6) in trailers.
     * `finish` with either throws IllegalArgumentException and abandons the response with H3_REQUEST_CANCELLED (RFC 9114
     * section 4.1.1): the client sees a failed body, never a trailer section.
     */
    @Test fun negative_ownTrailersRefuseHostAndContentLength() =
        h3Test {
            H3Pair.open().useScoped { p ->
                for (field in listOf("host" to "victim.example", "content-length" to "0")) {
                    val resp =
                        async {
                            runCatching {
                                val r = p.client.request(get())
                                r.body.readAllBytes()
                                r.trailers.await()
                            }
                        }
                    val w = p.server.acceptRequest().respond(200)
                    w.output.writeStringUtf8("partial")
                    w.output.flush()
                    assertFailsWith<IllegalArgumentException>("$field") { w.finish(Http3Headers.of("x-ok" to "1", field)) }
                    val got = withTimeout(5.seconds) { resp.await() }
                    assertTrue(got.isFailure, "$field: the client got trailers ${got.getOrNull()}")
                    assertEquals(Http3ErrorCode.REQUEST_CANCELLED, assertIs<Http3Exception.Protocol>(got.exceptionOrNull()).h3Code)
                }
            }
        }

    /** Request trailers the server would reject reach the caller as IllegalArgumentException; the exchange is abandoned. */
    @Test fun invalidClientTrailersFailRequest() =
        h3Test {
            H3Pair.open().useScoped { p -> abandonForInvalidTrailers(p) }
        }

    /**
     * The same, with the request's packets lost: the reset drops the unsent HEADERS and DATA (RFC 9000 section 3.1), so the
     * server only ever sees RESET_STREAM and has no request to hand out. A test that waited for that request hung for the full
     * 30 s (release gate 43, Windows JVM; about 1 run in 100 on a macOS JVM without loss, when the reset reached the server's
     * request stream before its HEADERS were read).
     */
    @Test fun invalidClientTrailersOnLostRequest() =
        virtualTest {
            H3Pair.open().useScoped { p ->
                // the control streams are through: only the request is lost
                p.server.peerSettings
                    .filterNotNull()
                    .first()
                val delivered = CompletableDeferred<Unit>()
                p.quic.net.drop = { _, to, _ -> to == p.quic.server.localAddress && !delivered.isCompleted }
                abandonForInvalidTrailers(p) { delivered.complete(Unit) }
            }
        }

    /**
     * Sends a POST whose trailers are refused and expects IllegalArgumentException, then a GET on the same connection. The
     * server gets the abandoned request (stream 0) only when its HEADERS were read before the reset arrived, and then its
     * body fails; it never waits for that request, since a stream reset before its HEADERS is not a request.
     */
    private suspend fun CoroutineScope.abandonForInvalidTrailers(
        p: H3Pair,
        afterFailure: () -> Unit = {},
    ) {
        val server =
            launch {
                while (true) {
                    val r = p.server.acceptRequest()
                    if (r.streamId == 0L) {
                        val body = runCatching { r.body.readAllBytes() }
                        assertTrue(body.isFailure, "the abandoned request ended normally: ${body.getOrNull()?.decodeToString()}")
                        runCatching { r.respond(200).finish() }
                        continue
                    }
                    r.respond(204).finish()
                    break
                }
            }
        val post =
            http3Request("POST", "server.test", "/") {
                body = ByteReadChannel("ping")
                trailers = {
                    Http3Headers.of("transfer-encoding" to "chunked")
                }
            }
        val e =
            withTimeout(5.seconds) {
                runCatching {
                    val resp = p.client.request(post)
                    resp.body.readAllBytes()
                    resp.trailers.await()
                }.exceptionOrNull()
            }
        assertIs<IllegalArgumentException>(e, "got $e")
        afterFailure()
        // the connection outlives the abandoned exchange
        val next = withTimeout(5.seconds) { p.client.request(get()) }
        assertEquals(204, next.status)
        assertEquals(4L, next.streamId, "the abandoned request had stream 0")
        withTimeout(5.seconds) { server.join() }
    }

    /**
     * RFC 9114 section 4.1: "Clients MUST NOT discard complete responses as a result of having their request terminated
     * abruptly". A server sends a complete response and stops the request stream with a code other than H3_NO_ERROR
     * before the client's flush after its HEADERS: the request still returns that response, and the application writing
     * the request body is released with the stop.
     */
    @Test fun completeResponseSurvivesAnAbruptStopBeforeTheBody() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                client.session.afterRequestHeadersForTest = { st -> awaitOutputStopped(st) }
                val raw = RawPeer(s)
                raw.openControl()
                client.peerSettings.filterNotNull().first()
                launch {
                    val st = withTimeout(PROMPT) { s.acceptBidi() }
                    st.output.writeFully(raw.headers(st.id, listOf(":status" to "413")) + raw.data("too large".encodeToByteArray()))
                    peerMayHaveClosed { st.output.flushAndClose() }
                    st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                }
                val body = ByteChannel()
                val resp = client.request(http3Request("POST", "server.test", "/") { this.body = body })
                assertEquals(413, resp.status)
                assertEquals("too large", resp.body.readAllBytes().decodeToString())
                val stopped =
                    withTimeout(PROMPT) {
                        while (body.closedCause == null) beforeNextLook()
                        generateSequence(body.closedCause) { it.cause }.firstNotNullOfOrNull { it as? QuicException.StreamError.Stopped }
                    }
                assertEquals(
                    Http3ErrorCode.REQUEST_CANCELLED,
                    stopped?.code,
                    "the body writer is released with the stop, got ${body.closedCause}",
                )
            }
        }

    /** A request body the application never reads is stopped with H3_NO_ERROR once the response is complete (RFC 9114 section 4.1). */
    @Test fun unreadBodyIsStoppedAfterResponse() =
        virtualTest {
            H3Pair.open().useScoped { p ->
                val served = CompletableDeferred<io.kuicksilver.http3.Http3ServerRequest>()
                launch {
                    val r = p.server.acceptRequest()
                    r.respond(404).finish()
                    served.complete(r)
                }
                val body = ByteChannel()
                launch {
                    runCatching {
                        repeat(128) {
                            body.writeFully(ByteArray(64 * 1024))
                            body.flush()
                        }
                        body.flushAndClose()
                    }
                } // chunks: the channel stays open while the uploader waits
                val resp =
                    p.client.request(
                        http3Request("POST", "server.test", "/") {
                            this.body = body
                        },
                    )
                assertEquals(404, resp.status)
                val r = served.await()
                assertEquals(
                    true,
                    withTimeoutOrNull(PROMPT) {
                        while (r.body.closedCause == null) beforeNextLook()
                        true
                    },
                    "the unread body is dropped once the response is complete",
                )
                // what the server read before dropping the body is bounded by the pump's buffer and the QUIC windows, not by the body size
                pass(300.milliseconds)
                assertTrue(
                    p.server.quic.stats.bytesReceived < 3L * 1024 * 1024,
                    "server read ${p.server.quic.stats.bytesReceived} bytes of an 8 MiB body it never consumed",
                )
                // The uploader is told to stop with H3_NO_ERROR (RFC 9114 section 4.1), not left blocked on flow control
                val stopped =
                    withTimeoutOrNull(PROMPT) {
                        while (body.closedCause == null) beforeNextLook()
                        generateSequence(body.closedCause) { it.cause }.firstNotNullOfOrNull { it as? QuicException.StreamError.Stopped }
                    }
                assertEquals(
                    Http3ErrorCode.NO_ERROR,
                    stopped?.code,
                    "the client's body send ends with STOP_SENDING H3_NO_ERROR, got ${body.closedCause}",
                )
            }
        }

    /**
     * Answered-but-unread bodies are stopped, so their streams close and the peer gets its stream credit back.
     * This relies on kuicksilver-quic retiring a stopped receive half once its final size is known: a stopped StreamInput
     * never reads again, so the stream cannot count as closed through a read.
     */
    @Test fun unreadBodiesDoNotExhaustStreamCredit() =
        h3Test {
            H3Pair.open(serverQuic = quicConfig { maxBidiStreams = 3 }).useScoped { p ->
                launch {
                    while (true) {
                        val r = p.server.acceptRequest()
                        r.respond(404).finish()
                    }
                }
                repeat(6) { i ->
                    val body = ByteChannel()
                    launch {
                        runCatching {
                            body.writeFully(ByteArray(4 * 1024 * 1024))
                            body.flushAndClose()
                        }
                    }
                    val resp =
                        withTimeoutOrNull(
                            5.seconds,
                        ) {
                            p.client.request(
                                http3Request("POST", "server.test", "/$i") {
                                    this.body = body
                                },
                            )
                        }
                    assertEquals(404, resp?.status, "request $i is answered")
                    resp!!.body.readAllBytes()
                }
                coroutineContext.cancelChildren()
            }
        }
}
