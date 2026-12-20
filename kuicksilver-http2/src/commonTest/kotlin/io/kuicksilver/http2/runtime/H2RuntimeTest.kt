// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameDecoder
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.hpack.HpackEncoder
import io.kuicksilver.http2.http2Settings
import io.kuicksilver.io.ConnectionEndedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * The coroutine runtime over in-memory byte channels, under virtual time: our client against our server runtime, and
 * against a raw peer that writes frames by hand where a real server would not misbehave the way the test needs.
 */
class H2RuntimeTest {
    private val get = listOf<Pair<String, String>>()

    private class Wire {
        val toServer = ByteChannel()
        val toClient = ByteChannel()

        fun close() {
            toServer.close()
            toClient.close()
        }
    }

    private fun TestScope.clock(): () -> Long = { testScheduler.currentTime * 1_000_000 }

    private suspend fun TestScope.pair(
        clientSettings: Http2Settings = Http2Settings.Default,
        serverSettings: Http2Settings = Http2Settings.Default,
        pingInterval: Duration = Duration.INFINITE,
    ): Triple<H2ClientConnection, H2ServerConnection, Wire> {
        val w = Wire()
        val server = H2ServerConnection.start(w.toServer, w.toClient, serverSettings, backgroundScope, { w.close() }, clock())
        val client =
            H2ClientConnection.start(
                w.toClient,
                w.toServer,
                clientSettings,
                backgroundScope,
                pingInterval,
                { w.close() },
                clock = clock(),
            )
        return Triple(client, server, w)
    }

    private fun H2ClientConnection.get(path: String = "/"): H2ClientStream {
        assertTrue(tryReserve())
        return open("GET", "https", "example.com", path, get, endStream = true)
    }

    private fun CoroutineScope.serve(
        server: H2ServerConnection,
        handler: suspend (H2ServerStream) -> Unit,
    ) = launch {
        for (r in server.requests) {
            launch {
                try {
                    handler(r)
                } finally {
                    r.release()
                }
            }
        }
    }

    private suspend fun ByteReadChannel.readAll(): ByteArray = readBuffer().readByteArray()

    @Test fun requestAndResponseWithTrailers() =
        runTest {
            val (client, server, _) = pair()
            backgroundScope.serve(server) { r ->
                assertEquals("/hello", r.path)
                r.respond(200, listOf("content-type" to "text/plain"))
                r.sendBody(ByteReadChannel("hello".encodeToByteArray()), end = false)
                r.trailers(listOf("grpc-status" to "0"))
            }
            val s = client.get("/hello")
            val head = s.response()
            assertEquals(200, head.status)
            assertEquals(listOf("content-type" to "text/plain"), head.fields)
            assertEquals("hello", s.body.readAll().decodeToString())
            assertEquals(listOf("grpc-status" to "0"), s.trailers)
            s.release()
            runCurrent()
            assertEquals(0, client.reservedStreams)
        }

    /**
     * RFC 9218 sections 7, 7.1, 8 through the runtime: an update that came before the request applies when the engine
     * schedules the stream, later ones follow in order, and once the response chose its priority they still reach the
     * engine as the client's signal but no longer change the scheduling.
     */
    @Test fun priorityUpdatesFollowTheClientUntilTheResponseChooses() =
        runTest {
            val (client, server, _) = pair()
            val signals = ArrayList<Pair<Int, Long>>()
            val policy =
                object : PriorityPolicy {
                    override fun parse(value: String): Int = value.removePrefix("u=").toInt() * 2

                    override fun signal(
                        urgency: Int,
                        incremental: Boolean,
                        seq: Long,
                    ) {
                        signals += urgency to seq
                    }
                }
            val got = CompletableDeferred<H2ServerStream>()
            backgroundScope.launch { got.complete(server.requests.receive()) }
            assertTrue(client.tryReserve())
            val s = client.open("GET", "https", "example.com", "/", get, endStream = false)
            assertTrue(s.priorityUpdate("u=5", 5)) // a control frame: it reaches the server ahead of the request's HEADERS
            val r = got.await()
            r.schedule(3, false, policy)
            assertEquals(5, r.urgency)
            assertTrue(s.priorityUpdate("u=6", 6))
            runCurrent()
            assertEquals(6, r.urgency)
            r.choosePriority { _, incremental -> if (incremental) 1 else 0 } // u=0, the incremental parameter kept
            assertEquals(0, r.urgency)
            assertTrue(s.priorityUpdate("u=7", 7))
            runCurrent()
            assertEquals(0, r.urgency, "the response's choice stays")
            assertEquals(listOf(5, 6, 7), signals.map { it.first })
            assertEquals(signals.map { it.second }.sorted(), signals.map { it.second })
            s.cancel()
            s.release()
            r.release()
        }

    /**
     * RFC 9113 sections 8.2.1, 8.2.2, 8.3.2: a response head or trailers the server would generate against the rules are
     * never sent (a character above U+00FF would reach HPACK as its low byte: U+010D as CR); the stream is reset with
     * INTERNAL_ERROR and the handler's call fails with IllegalArgumentException.
     */
    @Test fun negative_invalidResponseFieldsAreNeverSent() =
        runTest {
            val (client, server, _) = pair()
            val heads =
                listOf<Pair<Int, List<Pair<String, String>>>>(
                    200 to listOf("x-name" to "a\u010Db"), // U+010D: CR as its low byte
                    200 to listOf("x-name" to "a\rb"),
                    200 to listOf("X-Upper" to "v"),
                    200 to listOf("x-del\u007F" to "v"),
                    200 to listOf("connection" to "close"),
                    200 to listOf("te" to "trailers"),
                    42 to emptyList(),
                    101 to emptyList(),
                )
            for ((status, fields) in heads) {
                val failure = CompletableDeferred<Throwable?>()
                val job =
                    backgroundScope.launch {
                        val r = server.requests.receive()
                        failure.complete(runCatching { r.respond(status, fields, endStream = true) }.exceptionOrNull())
                        r.release()
                    }
                val s = client.get()
                val e = assertFailsWith<Http2Exception> { s.response() }
                assertIs<Http2Exception.StreamReset>(e, "$status $fields: $e")
                assertEquals(Http2ErrorCode.INTERNAL_ERROR, e.code)
                assertIs<IllegalArgumentException>(failure.await(), "$status $fields")
                job.join()
                s.release()
            }
            // trailers too
            val failure = CompletableDeferred<Throwable?>()
            backgroundScope.launch {
                val r = server.requests.receive()
                r.respond(200)
                failure.complete(runCatching { r.trailers(listOf("x-t" to "a\u0100")) }.exceptionOrNull())
                r.release()
            }
            val s = client.get()
            // the head may still have been queued: the reset drops it, else the body fails
            val e = assertFailsWith<Http2Exception.StreamReset> { s.response().also { s.body.readAll() } }
            assertEquals(Http2ErrorCode.INTERNAL_ERROR, e.code)
            assertIs<IllegalArgumentException>(failure.await())
            s.release()
        }

    /**
     * RFC 9110 section 6.5.1: "A sender MUST NOT generate a trailer field unless the sender knows the corresponding header
     * field name's definition permits the field to be sent in trailers". `host` (section 7.2) and `content-length` (section
     * 8.6) are fields this stack interprets for routing and framing: our trailers with either are never sent, the stream is
     * reset with INTERNAL_ERROR and the handler's call fails with IllegalArgumentException; the client gets no trailers.
     */
    @Test fun negative_ownTrailersRefuseHostAndContentLength() =
        runTest {
            val (client, server, _) = pair()
            for (field in listOf("host" to "victim.example", "content-length" to "0")) {
                val failure = CompletableDeferred<Throwable?>()
                val job =
                    backgroundScope.launch {
                        val r = server.requests.receive()
                        r.respond(200)
                        failure.complete(runCatching { r.trailers(listOf("x-ok" to "1", field)) }.exceptionOrNull())
                        r.release()
                    }
                val s = client.get()
                val e = assertFailsWith<Http2Exception.StreamReset>("$field") { s.response().also { s.body.readAll() } }
                assertEquals(Http2ErrorCode.INTERNAL_ERROR, e.code, "$field")
                assertIs<IllegalArgumentException>(failure.await(), "$field")
                assertNull(s.trailers, "$field: no trailers reached the client")
                job.join()
                s.release()
            }
        }

    @Test fun postBodyGoesWithinWindowsAndEnds() =
        runTest {
            // a body that fills the server's stream window exactly still ends (an empty END_STREAM frame needs no window)
            val (client, server, _) =
                pair(
                    serverSettings =
                        http2Settings {
                            initialStreamWindow = 65_536
                            maxStreamWindow = 65_536
                        },
                )
            val got =
                async {
                    server.requests.receive().let { r ->
                        r.body
                            .readAll()
                            .size
                            .also { r.respond(204, endStream = true) }
                    }
                }
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", listOf("content-length" to "65536"), endStream = false)
            s.sendBody(ByteReadChannel(ByteArray(65_536)), stallMillis = null) { error("stall") }
            assertEquals(204, s.response().status)
            assertEquals(65_536, got.await())
            s.release()
        }

    /**
     * Flow control follows the application's reading (RFC 9113 section 5.2): a client that does not read stops the server
     * at the stream window, and reading lets the rest through. Memory on the client stays within the window.
     */
    @Test fun streamingBodyBackpressure() =
        runTest {
            val window = 65_536
            val (client, server, _) =
                pair(
                    clientSettings =
                        http2Settings {
                            initialStreamWindow = window.toLong()
                            maxStreamWindow = window.toLong()
                            initialConnectionWindow = 1 shl 20
                        },
                )
            val total = 8 shl 20 // above what the source channel buffers by itself (1 MiB)
            var sent = 0L
            val done =
                backgroundScope.async {
                    val r = server.requests.receive()
                    r.respond(200)
                    val src = ByteChannel()
                    launch {
                        val chunk = ByteArray(4096)
                        repeat(total / chunk.size) {
                            src.writeFully(chunk)
                            src.flush()
                            sent += chunk.size
                        }
                        src.close()
                    }
                    r.sendBody(src)
                }
            val s = client.get()
            s.response()
            advanceTimeBy(10_000)
            runCurrent()
            // the server stopped near the window: what it handed over is at most the window plus what its source buffered
            assertTrue(sent < total, "the server must stop at the client's window, sent $sent")
            assertFalse(done.isCompleted)
            assertEquals(total, s.body.readAll().size)
            done.await()
            s.release()
        }

    /**
     * Section 5.1.1: identifiers cannot be reused. A connection whose last odd identifier was used takes no new request
     * (it is no longer usable, so the pool moves on) and closes once its streams are done.
     */
    @Test fun streamIdentifiersExhaustedRetireTheConnection() =
        runTest {
            val (client, server, _) = pair()
            backgroundScope.serve(server) { r -> r.respond(200, endStream = true) }
            client.rt.lock.withLock { client.rt.core.nextStreamIdForTest(Int.MAX_VALUE) } // 2^31 - 1, the last one
            val last = client.get()
            assertEquals(Int.MAX_VALUE, last.id)
            assertFalse(client.isUsable, "no identifier left: no new stream on this connection")
            assertFalse(client.tryReserve())
            assertEquals(200, last.response().status)
            last.release()
            runCurrent()
            assertTrue(client.isClosed, "the connection closes once its last stream is done")
        }

    /**
     * A body whose end is known with its last bytes (a source that is exhausted and closed once read, such as a byte array)
     * ends on its last DATA frame: no empty DATA frame after it. A source whose end comes only later (a channel closed after
     * its last write) still ends with an empty DATA frame carrying END_STREAM.
     */
    @Test fun negative_aKnownEndGoesOnTheLastDataFrame() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            assertTrue(client.tryReserve())
            val a = client.open("POST", "https", "example.com", "/", get, endStream = false)
            a.sendBody(ByteReadChannel(ByteArray(40_000) { it.toByte() }), stallMillis = null) { error("stall") }
            runCurrent()
            val known = srv.read().filterIsInstance<Frame.Data>().filter { it.streamId == a.id }
            assertEquals(listOf(16_384, 16_384, 7_232), known.map { it.data.size })
            assertEquals(listOf(false, false, true), known.map { it.endStream })

            assertTrue(client.tryReserve())
            val b = client.open("POST", "https", "example.com", "/", get, endStream = false)
            val body = ByteChannel()
            val sending = backgroundScope.async { b.sendBody(body, stallMillis = null) { error("stall") } }
            body.writeFully("hello".encodeToByteArray())
            body.flush()
            runCurrent()
            body.close()
            sending.await()
            runCurrent()
            val later = srv.read().filterIsInstance<Frame.Data>().filter { it.streamId == b.id }
            assertEquals(listOf(5, 0), later.map { it.data.size })
            assertEquals(listOf(false, true), later.map { it.endStream })
            a.release()
            b.release()
        }

    @Test fun negative_contentLengthMismatchIsMalformed() =
        runTest {
            val (client, server, _) = pair()
            backgroundScope.serve(server) { r ->
                r.respond(200, listOf("content-length" to "10"))
                r.sendBody(ByteReadChannel("short".encodeToByteArray()))
            }
            val s = client.get()
            assertEquals(200, s.response().status)
            // RFC 9113 section 8.1.1: the content does not match content-length: the response is malformed, not complete
            assertFailsWith<Http2Exception.MalformedMessage> { s.body.readAll() }
            s.release()
        }

    /**
     * A stream error of ours in the peer's message fails the stream and resets it in the core in one step
     * (H2Runtime.failAndReset), as a body that fails or a cancel does (H2FailOrderTest): whoever the failure wakes finds
     * the stream closed in the core, never open with the reset still to come. [answer] is the server's message on the
     * client's GET, [code] the reset it earns, [expected] the failure. Before, these paths failed first and reset after.
     * The application's reset after it sends nothing more (RFC 9113 section 5.4.2: one RST_STREAM per stream).
     */
    private fun ourStreamErrorIsResetBeforeItsFailureWakesAnyone(
        code: Http2ErrorCode,
        expected: kotlin.reflect.KClass<out Http2Exception>,
        answer: suspend RawServer.(id: Int) -> Unit,
    ) = runTest {
        val (srv, deferred) = raw()
        srv.settings()
        val client = deferred.await()
        val s = client.get()
        runCurrent()
        srv.read()
        val atTheFailure = ArrayList<String>()
        s.onFailedForTest { e -> atTheFailure += "${e::class.simpleName} ${s.coreStateForTest}" }
        srv.answer(s.id)
        runCurrent()
        assertEquals(listOf("${expected.simpleName} ${io.kuicksilver.http2.core.StreamState.CLOSED}"), atTheFailure)
        s.cancel() // the call ended meanwhile: nothing more goes out
        runCurrent()
        val resets = srv.read().filterIsInstance<Frame.RstStream>().filter { it.streamId == s.id }
        assertEquals(listOf(code.code), resets.map { it.errorCode })
        assertTrue(client.isUsable, "a stream error, not the connection's")
        s.release()
        runCurrent()
        assertTrue(srv.read().none { it is Frame.RstStream }, "no second RST_STREAM at the release")
    }

    /** RFC 9113 section 8.1.1: content-length 3 and 5 bytes of content is a malformed response, a PROTOCOL_ERROR. */
    @Test fun negative_aMalformedResponseIsResetBeforeItsFailureWakesAnyone() =
        ourStreamErrorIsResetBeforeItsFailureWakesAnyone(Http2ErrorCode.PROTOCOL_ERROR, Http2Exception.MalformedMessage::class) { id ->
            write(
                headers(id, listOf(":status" to "200", "content-length" to "3"), endStream = false),
                FrameEncoder.data(id, "short".encodeToByteArray(), 0, 5, false),
            )
        }

    /**
     * RFC 9113 section 8.2: a response head above our SETTINGS_MAX_HEADER_LIST_SIZE (64 KiB) fails the request, whose
     * stream is reset with CANCEL.
     */
    @Test fun negative_aResponseHeadAboveTheListSizeIsResetBeforeItsFailureWakesAnyone() =
        ourStreamErrorIsResetBeforeItsFailureWakesAnyone(Http2ErrorCode.CANCEL, Http2Exception.FieldSectionTooLarge::class) { id ->
            // :status 200, then literal fields without indexing (RFC 7541 section 6.2.2), 5 x 15000 bytes: above 64 KiB,
            // in a HEADERS and CONTINUATIONs of at most the default SETTINGS_MAX_FRAME_SIZE (16384)
            val big =
                (1..5).fold(byteArrayOf(0x88.toByte())) { b, n ->
                    b + byteArrayOf(0x00) + hpackString("x-big-$n") + hpackString("b".repeat(15_000))
                }
            val parts = big.toList().chunked(16_000).map { it.toByteArray() }
            write(
                FrameEncoder.headers(id, parts.first(), false, parts.size == 1, -1),
                *parts.drop(1).mapIndexed { i, part -> FrameEncoder.continuation(id, part, i == parts.size - 2) }.toTypedArray(),
            )
        }

    @Test fun negative_resetFailsTheBodyNotEndsIt() =
        runTest {
            val (client, server, _) = pair()
            val gotPart = kotlinx.coroutines.CompletableDeferred<Unit>()
            backgroundScope.serve(server) { r ->
                r.respond(200)
                r.sendBody(ByteReadChannel("part".encodeToByteArray()), end = false)
                gotPart.await() // a reset drops what is still queued (RFC 9113 section 6.4): the part must be out first
                r.reset(Http2ErrorCode.INTERNAL_ERROR)
            }
            val s = client.get()
            s.response()
            val part = ByteArray(4)
            assertEquals(4, s.body.readAvailable(part, 0, 4))
            assertContentEquals("part".encodeToByteArray(), part)
            gotPart.complete(Unit)
            // ktor-io answers -1 for a channel closed with a cause; this body throws instead: a cut body is never complete
            val e = assertFailsWith<Http2Exception.StreamReset> { s.body.readAll() }
            assertEquals(Http2ErrorCode.INTERNAL_ERROR, e.code)
            assertFalse(e.notProcessed)
            s.release()
        }

    @Test fun cancelSendsRstStreamCancel() =
        runTest {
            val (client, server, _) = pair()
            val seen =
                async {
                    server.requests.receive().let { r ->
                        r.respond(200)
                        assertFailsWith<Http2Exception.StreamReset> { r.body.readAll() }.code
                    }
                }
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            s.response()
            s.release() // the call ended with the stream unfinished both ways
            assertEquals(Http2ErrorCode.CANCEL, seen.await())
        }

    /** The engine's view of a server stream: its failure (here the client's CANCEL) reaches the handler; idle once released. */
    @Test fun serverStreamFailureReachesTheHandlerAndReleaseCounts() =
        runTest {
            val (client, server, _) = pair()
            val failure = kotlinx.coroutines.CompletableDeferred<Throwable>()
            val req =
                backgroundScope.async {
                    server.requests.receive().also { r ->
                        r.invokeOnFailure { failure.complete(it) }
                        r.respond(200)
                    }
                }
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/up", listOf("content-length" to "3"), endStream = false)
            val r = req.await()
            assertEquals("https", r.scheme)
            assertEquals(3L, r.contentLength)
            assertEquals(1, server.openRequests.value)
            s.response()
            s.cancel()
            val e = assertIs<Http2Exception.StreamReset>(failure.await())
            assertEquals(Http2ErrorCode.CANCEL, e.code)
            r.release()
            r.release() // once only
            assertEquals(0, server.openRequests.value)
            s.release()
        }

    /**
     * A response whose END_STREAM the core has queued is complete (our side ended, RFC 9113 section 8.1), also when the
     * connection ends right after, before the sender returns: the stream, ended both ways, is not failed, so the engine
     * does not cancel a handler that answered in full. Before, our side was marked ended only after the core's section had
     * released the lock and woken the writer, and a loss in that gap failed the stream. The hook ends the connection in
     * that gap, on the last DATA frame (a body whose end is known with its last bytes) and on the empty END_STREAM frame
     * (a body whose end comes after them).
     */
    @Test fun aResponseWhoseEndStreamIsQueuedIsNotFailedByTheConnectionsEnd() =
        runTest {
            for (endWithTheLastBytes in listOf(true, false)) {
                val (client, server, _) = pair()
                var hooked = 0
                server.rt.afterEndStreamQueuedForTest = {
                    hooked++
                    server.rt.lost(IOException("the transport ended"))
                }
                val failure = CompletableDeferred<Throwable>()
                val sent = CompletableDeferred<Result<Unit>>()
                val body = ByteChannel()
                backgroundScope.launch {
                    val r = server.requests.receive()
                    r.invokeOnFailure { failure.complete(it) }
                    r.respond(200)
                    val source = if (endWithTheLastBytes) ByteReadChannel("ok".encodeToByteArray()) else body
                    sent.complete(runCatching { r.sendBody(source, stallMillis = null) { error("stall") } })
                    r.release()
                }
                client.get()
                runCurrent()
                if (!endWithTheLastBytes) {
                    body.writeFully("ok".encodeToByteArray())
                    body.flush()
                    runCurrent()
                    body.close()
                }
                runCurrent()
                assertTrue(sent.await().isSuccess, "endWithTheLastBytes=$endWithTheLastBytes: ${sent.await()}")
                assertEquals(1, hooked, "endWithTheLastBytes=$endWithTheLastBytes: the hook did not run once")
                runCurrent()
                assertFalse(
                    failure.isCompleted,
                    "endWithTheLastBytes=$endWithTheLastBytes: a stream complete both ways failed: " +
                        "${if (failure.isCompleted) failure.await() else null}",
                )
            }
        }

    /** RFC 9113 section 8.1: the handler is done after a complete response; the client still sending is told to stop. */
    @Test fun releasedAfterCompleteResponseTheClientIsStoppedWithNoError() =
        runTest {
            val (client, server, _) = pair()
            backgroundScope.serve(server) { r -> r.respond(200, endStream = true) }
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            assertEquals(200, s.response().status)
            // the request body is not wanted: sending it ends quietly (the server stopped the stream with NO_ERROR)
            s.sendBody(ByteReadChannel(ByteArray(1 shl 20)), stallMillis = null) { error("stall") }
            assertEquals(0, s.body.readAll().size)
            s.release()
        }

    // ---- against a raw server ----

    /** How the runtime closed the transport: hard ([closeTransport]) or in order ([closeTransportGracefully]). */
    private class TransportCloses {
        var hard = 0
        var graceful = 0
    }

    /** A server that writes frames by hand; [read] decodes what the client wrote after its preface. */
    private class RawServer(
        val w: Wire,
    ) {
        val hpack = HpackEncoder()
        private val dec = FrameDecoder(H2.MAX_MAX_FRAME_SIZE)
        private var prefaceLeft = H2.PREFACE.size
        private val buf = ByteArray(65_536)

        suspend fun write(vararg frames: ByteArray) {
            for (f in frames) w.toClient.writeFully(f)
            w.toClient.flush()
        }

        suspend fun settings(vararg kv: Pair<Int, Long>) =
            write(FrameEncoder.settings(kv.map { it.first }.toIntArray(), kv.map { it.second }.toLongArray()))

        /** Frames the client wrote so far (without waiting for more). */
        suspend fun read(): List<Frame> {
            val out = mutableListOf<Frame>()
            while (w.toServer.availableForReadCompat() > 0) {
                val n = w.toServer.readAvailable(buf, 0, buf.size)
                var p = 0
                if (prefaceLeft > 0) {
                    val k = minOf(prefaceLeft, n)
                    prefaceLeft -= k
                    p = k
                }
                while (p < n) {
                    p += dec.feed(buf, p, n - p)
                    while (true) out += dec.next() ?: break
                }
            }
            return out
        }

        fun headers(
            id: Int,
            fields: List<Pair<String, String>>,
            endStream: Boolean,
        ): ByteArray = FrameEncoder.headers(id, hpack.encode(fields), endStream, true, -1)
    }

    private suspend fun TestScope.raw(
        pingInterval: Duration = Duration.INFINITE,
        closes: TransportCloses? = null,
        onChange: () -> Unit = {},
    ): Pair<RawServer, kotlinx.coroutines.Deferred<H2ClientConnection>> {
        val w = Wire()
        val r = RawServer(w)
        // the tests here talk to a server that sent its SETTINGS: the connection is handed over once they arrived
        val client =
            backgroundScope.async {
                H2ClientConnection
                    .start(
                        w.toClient,
                        w.toServer,
                        Http2Settings.Default,
                        backgroundScope,
                        pingInterval,
                        {
                            closes?.let { it.hard++ }
                            w.close()
                        },
                        onChange = onChange,
                        clock = clock(),
                        closeTransportGracefully =
                            closes?.let { c ->
                                {
                                    c.graceful++
                                    w.close()
                                }
                            },
                    ).also { it.rt.prefaceReceived.await() }
            }
        runCurrent()
        return r to client
    }

    /**
     * RFC 9113 section 3.4: "clients are permitted to send additional frames to the server immediately after sending the
     * client connection preface, without waiting to receive the server connection preface". The connection is usable at
     * once and the first request's HEADERS leave before the server said anything.
     */
    @Test fun firstRequestLeavesBeforeTheServerPreface() =
        runTest {
            val w = Wire()
            val srv = RawServer(w)
            val client =
                withTimeout(1.seconds) {
                    H2ClientConnection.start(
                        w.toClient,
                        w.toServer,
                        Http2Settings.Default,
                        backgroundScope,
                        Duration.INFINITE,
                        { w.close() },
                        clock = clock(),
                    )
                }
            assertTrue(client.isUsable)
            val s = client.get("/first")
            assertTrue(s.openedBeforeServerSettings)
            runCurrent()
            val sent = srv.read()
            val headers = sent.filterIsInstance<Frame.Headers>().single()
            assertEquals(s.id, headers.streamId)
            assertTrue(headers.endStream)
            // the server's preface and its answer come after; the request completes normally
            srv.settings()
            srv.write(srv.headers(s.id, listOf(":status" to "200"), endStream = true))
            assertEquals(200, s.response().status)
            s.release()
            val later = client.get("/later")
            assertFalse(later.openedBeforeServerSettings)
            later.release()
        }

    /**
     * A server that never sends its preface: the requests sent meanwhile fail once the preface deadline passes, the
     * connection ends with SETTINGS_TIMEOUT (RFC 9113 section 6.5.3: our SETTINGS cannot be acknowledged before the server's
     * preface) and its transport is closed. Not before the deadline.
     */
    @Test fun negative_noServerPrefaceFailsTheRequestsAtTheDeadline() =
        runTest {
            val w = Wire()
            val srv = RawServer(w)
            val client =
                H2ClientConnection.start(
                    w.toClient,
                    w.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w.close() },
                    clock = clock(),
                    prefaceTimeout = 5.seconds,
                )
            val s = client.get()
            advanceTimeBy(4_999)
            runCurrent()
            assertTrue(client.isUsable, "before the deadline the connection stands")
            assertFalse(s.hasResponse)
            advanceTimeBy(2)
            runCurrent()
            val e = assertFailsWith<Http2Exception.ConnectionClosed> { s.response() }
            assertEquals(Http2ErrorCode.SETTINGS_TIMEOUT, e.code)
            assertFalse(e.byPeer)
            assertTrue(client.serverPrefaceMissed)
            assertFalse(client.isUsable)
            val goAway = srv.read().filterIsInstance<Frame.GoAway>().single()
            assertEquals(Http2ErrorCode.SETTINGS_TIMEOUT.code, goAway.errorCode)
            s.release()
            runCurrent()
            assertTrue(w.toServer.isClosedForWrite, "the transport is closed")
        }

    /**
     * Before the server's SETTINGS the connection grants one stream (the request that opened it): its
     * SETTINGS_MAX_CONCURRENT_STREAMS is not known yet, and streams beyond it would be refused (RFC 9113 section 5.1.2). The
     * SETTINGS raise that to the server's limit; a stream refused all the same (REFUSED_STREAM) is not processed (section
     * 8.7) and says it was opened before them.
     */
    @Test fun oneStreamUntilTheServerSettingsThenItsLimit() =
        runTest {
            val w = Wire()
            val srv = RawServer(w)
            val client =
                H2ClientConnection.start(w.toClient, w.toServer, Http2Settings.Default, backgroundScope, Duration.INFINITE, {
                    w.close()
                }, clock = clock())
            assertFalse(client.serverSettingsReceived)
            val a = client.get("/a")
            assertFalse(client.tryReserve(), "one stream before the server's SETTINGS")
            runCurrent()
            assertEquals(1, srv.read().filterIsInstance<Frame.Headers>().size)
            srv.settings(0x3 to 2L) // SETTINGS_MAX_CONCURRENT_STREAMS = 2
            runCurrent()
            assertTrue(client.serverSettingsReceived)
            val b = client.get("/b")
            assertFalse(b.openedBeforeServerSettings)
            assertFalse(client.tryReserve(), "two open, and the server allows two")
            srv.write(FrameEncoder.rstStream(a.id, Http2ErrorCode.REFUSED_STREAM.code))
            val e = assertFailsWith<Http2Exception.StreamReset> { a.response() }
            assertEquals(Http2ErrorCode.REFUSED_STREAM, e.code)
            assertTrue(e.notProcessed)
            assertTrue(a.openedBeforeServerSettings)
            a.release()
            runCurrent()
            assertTrue(client.tryReserve(), "below the limit again")
            client.unreserve()
            srv.write(srv.headers(b.id, listOf(":status" to "200"), endStream = true))
            assertEquals(200, b.response().status)
            b.release()
        }

    /**
     * A preface deadline longer than `settingsAckTimeout` (10 s): our SETTINGS are not taken for unacknowledged before the
     * server's preface could have come (it acknowledges only after its own, section 3.4), so the connection stands until
     * the preface deadline and then fails as a missed preface. Once the preface came, the acknowledgement gets its 10 s
     * from then.
     */
    @Test fun negative_prefaceDeadlineBeyondTheSettingsAckTimeout() =
        runTest {
            val w = Wire()
            val srv = RawServer(w)
            val client =
                H2ClientConnection.start(
                    w.toClient,
                    w.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w.close() },
                    clock = clock(),
                    prefaceTimeout = 30.seconds,
                )
            val s = client.get()
            advanceTimeBy(29_000)
            runCurrent()
            assertTrue(client.isUsable, "no SETTINGS_TIMEOUT at 10 s while the preface may still come")
            advanceTimeBy(1_001)
            runCurrent()
            val e = assertFailsWith<Http2Exception.ConnectionClosed> { s.response() }
            assertEquals(Http2ErrorCode.SETTINGS_TIMEOUT, e.code)
            assertTrue(client.serverPrefaceMissed)
            s.release()

            // a preface that comes at 20 s: the acknowledgement is due 10 s later, not at once
            val w2 = Wire()
            val srv2 = RawServer(w2)
            val late =
                H2ClientConnection.start(
                    w2.toClient,
                    w2.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w2.close() },
                    clock = clock(),
                    prefaceTimeout = 30.seconds,
                )
            advanceTimeBy(20_000)
            srv2.settings()
            runCurrent()
            assertTrue(late.isUsable, "the acknowledgement's time starts with the preface")
            advanceTimeBy(10_001)
            runCurrent()
            assertFalse(late.isUsable, "no acknowledgement within 10 s of the preface")
            assertFalse(late.serverPrefaceMissed)
            srv.read()
        }

    @Test fun goAwayStreamsAboveLastIdAreNotProcessed() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            val a = client.get("/a")
            val b = client.get("/b")
            runCurrent()
            srv.read()
            // RFC 9113 section 6.8: stream 3 is above the last stream the server will process
            srv.write(FrameEncoder.goAway(a.id, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
            runCurrent()
            val e = assertFailsWith<Http2Exception> { b.response() }
            assertTrue(e.notProcessed, "a stream above GOAWAY's last stream id was not processed: $e")
            assertFalse(client.isUsable)
            srv.write(srv.headers(a.id, listOf(":status" to "200"), endStream = true))
            assertEquals(200, a.response().status)
            a.release()
            b.release()
        }

    /**
     * RFC 8441 section 4: `:protocol` only once the server sent SETTINGS_ENABLE_CONNECT_PROTOCOL = 1; before (or without)
     * it the request fails locally with IllegalArgumentException instead of going out malformed.
     */
    @Test fun negative_extendedConnectNeedsTheServersSetting() =
        runTest {
            for (enabled in listOf(false, true)) {
                val (srv, deferred) = raw()
                if (enabled) srv.settings(SettingId.ENABLE_CONNECT_PROTOCOL to 1L) else srv.settings()
                val client = deferred.await()
                assertTrue(client.tryReserve())
                val open = {
                    client.open("CONNECT", "https", "example.com", "/chat", listOf(":protocol" to "websocket"), endStream = false)
                }
                if (enabled) {
                    open().release()
                } else {
                    assertFailsWith<IllegalArgumentException> { open() }
                }
            }
        }

    /**
     * RFC 9113 section 6.8: "Receivers of a GOAWAY frame MUST NOT open additional streams on the connection". Requests
     * whose HEADERS were still queued when a graceful GOAWAY (last stream 2^31 - 1) arrived are not written: they fail as
     * not processed (the engine retries them elsewhere), and the server sees no HEADERS.
     */
    @Test fun negative_queuedRequestsAreNotOpenedAfterAGoAway() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            runCurrent()
            srv.read()
            val a = client.get("/a")
            val b = client.get("/b")
            // the GOAWAY reaches the core before the writer ran
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.goAway(Int.MAX_VALUE, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
            runCurrent()
            for (s in listOf(a, b)) {
                val e = assertFailsWith<Http2Exception> { s.response() }
                assertTrue(e.notProcessed, "a request never opened is not processed: $e")
                s.release()
            }
            assertTrue(srv.read().none { it is Frame.Headers }, "HEADERS went out after the GOAWAY")
        }

    /**
     * The class of Netty's 1d60263 (a graceful close that never completed when the last stream buffered behind a GOAWAY
     * failed): requests whose HEADERS were still queued when a GOAWAY with the last stream of the one in flight arrived fail
     * as not processed (RFC 9113 section 6.8), and the connection closes once the last stream is given back, whether that is
     * the stream in flight or the last refused one, and whichever ends first.
     */
    @Test fun goAwayRefusingQueuedRequestsClosesOnceTheLastStreamIsReleased() =
        runTest {
            for (refusedLast in listOf(true, false)) {
                val closes = TransportCloses()
                val (srv, deferred) = raw(closes = closes)
                srv.settings()
                val client = deferred.await()
                runCurrent()
                srv.read()
                val a = client.get("/a")
                runCurrent()
                assertEquals(listOf(a.id), srv.read().filterIsInstance<Frame.Headers>().map { it.streamId })
                val b = client.get("/b")
                val c = client.get("/c")
                val closed = backgroundScope.async { client.awaitClosed() }
                // the GOAWAY (last stream: a's) reaches the core before the writer wrote b's and c's HEADERS
                client.rt.receiveWithoutDispatchForTest(FrameEncoder.goAway(a.id, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
                runCurrent()
                for (s in listOf(b, c)) {
                    val e = assertFailsWith<Http2Exception> { s.response() }
                    assertTrue(e.notProcessed, "a request never opened is not processed: $e")
                }
                assertFalse(client.isUsable)
                b.release()
                if (!refusedLast) c.release()
                srv.write(srv.headers(a.id, listOf(":status" to "200"), endStream = true))
                assertEquals(200, a.response().status)
                a.release()
                runCurrent()
                if (refusedLast) {
                    assertFalse(closed.isCompleted, "closed while the engine still holds the refused stream ${c.id}")
                    c.release() // the last stream given back is the last refused one
                    runCurrent()
                }
                assertTrue(closed.isCompleted, "the connection did not close after its last stream (refusedLast = $refusedLast)")
                assertEquals(1, closes.hard + closes.graceful, "the transport closes once")
                assertEquals(0, client.reservedStreams)
                assertTrue(srv.read().none { it is Frame.Headers }, "HEADERS of a refused request went out")
            }
        }

    /**
     * The same with the last queued request cancelled by its caller (stream.cancel(), then its release) instead of refused:
     * before the GOAWAY (it never went out: neither HEADERS nor RST_STREAM, RFC 9113 section 5.1) or after it (it had
     * already failed as not processed), the connection still closes once the stream in flight ends.
     */
    @Test fun cancelledLastQueuedRequestDoesNotHoldTheCloseAfterAGoAway() =
        runTest {
            for (cancelFirst in listOf(true, false)) {
                val closes = TransportCloses()
                val (srv, deferred) = raw(closes = closes)
                srv.settings()
                val client = deferred.await()
                runCurrent()
                srv.read()
                val a = client.get("/a")
                runCurrent()
                srv.read()
                val b = client.get("/b")
                val closed = backgroundScope.async { client.awaitClosed() }
                if (cancelFirst) b.cancel()
                client.rt.receiveWithoutDispatchForTest(FrameEncoder.goAway(Int.MAX_VALUE, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
                runCurrent()
                if (!cancelFirst) b.cancel()
                val e = assertFailsWith<Http2Exception> { b.response() }
                // cancelled first: the caller's CANCEL; else the GOAWAY's refusal came first (not processed)
                if (!cancelFirst) assertTrue(e.notProcessed, "$e")
                b.release()
                runCurrent()
                assertFalse(closed.isCompleted, "closed under the stream in flight")
                srv.write(srv.headers(a.id, listOf(":status" to "200"), endStream = true))
                assertEquals(200, a.response().status)
                a.release()
                runCurrent()
                assertTrue(closed.isCompleted, "the connection did not close after its last stream (cancelFirst = $cancelFirst)")
                assertEquals(1, closes.hard + closes.graceful)
                val wire = srv.read()
                assertTrue(wire.none { it is Frame.Headers || (it is Frame.RstStream && it.streamId == b.id) }, "$wire")
            }
        }

    /**
     * The server side of the same class: requests the engine has not taken yet (queued in [H2ServerConnection.requests])
     * when the server goes away gracefully, one of them reset by the client meanwhile, are still delivered and released,
     * and the two-step GOAWAY (RFC 9113 section 6.8) ends with the connection closed once the last of them is released.
     */
    @Test fun serverGracefulGoAwayClosesAfterQueuedRequestsTheClientReset() =
        runTest {
            val (client, server, _) = pair()
            runCurrent() // the server's SETTINGS: the client may open three streams
            val a = client.get("/a")
            val b = client.get("/b")
            val c = client.get("/c")
            runCurrent()
            assertEquals(3, server.openRequests.value)
            val serverClosed = backgroundScope.async { server.awaitClosed() }
            val clientClosed = backgroundScope.async { client.awaitClosed() }
            server.shutdown() // GOAWAY 2^31 - 1 and a PING, then GOAWAY with the last stream taken
            c.cancel() // the client gives up the last one while it waits in the server's queue
            c.release()
            runCurrent()
            assertFalse(serverClosed.isCompleted, "closed with requests nobody took")
            val got = (1..3).map { assertNotNull(server.requests.tryReceive().getOrNull(), "a queued request was lost") }
            assertEquals(listOf("/a", "/b", "/c"), got.map { it.path })
            for (r in got.take(2)) r.respond(204, endStream = true)
            assertEquals(204, a.response().status)
            assertEquals(204, b.response().status)
            a.release()
            b.release()
            for (r in got) r.release()
            runCurrent()
            assertEquals(0, server.openRequests.value)
            assertTrue(serverClosed.isCompleted, "the server did not close after its last request")
            assertTrue(clientClosed.isCompleted, "the client did not close after the server's GOAWAY")
        }

    /**
     * A GOAWAY on a connection without streams closes the core at once, under the lock, while its event may still wait
     * for another thread's dispatch: whoever then finds the connection unusable must also see the GOAWAY's code (the pool
     * reads HTTP_1_1_REQUIRED from it, RFC 9113 section 7; seen too early it was null and the call failed with "the
     * server took no request", ClientH2Test.http11RequiredBeforeTheFirstRequest on the JDK 17 job).
     */
    @Test fun goAwayCodeIsKnownOnceTheConnectionIsUnusable() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            runCurrent()
            client.rt.holdDispatchForTest()
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.goAway(0, Http2ErrorCode.HTTP_1_1_REQUIRED.code, ByteArray(0)))
            assertFalse(client.tryReserve())
            assertEquals(Http2ErrorCode.HTTP_1_1_REQUIRED, client.goAwayCode, "the code of the GOAWAY that made it unusable")
            client.rt.releaseDispatchForTest()
            runCurrent()
            assertEquals(Http2ErrorCode.HTTP_1_1_REQUIRED, client.goAwayCode)
        }

    /**
     * A server may send more than one GOAWAY (RFC 9113 section 6.8); a later NO_ERROR one does not take back an earlier
     * HTTP_1_1_REQUIRED (section 7): the route must still go to HTTP/1.1 only.
     */
    @Test fun http11RequiredStaysAfterALaterNoErrorGoAway() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            val a = client.get("/a")
            runCurrent()
            srv.read()
            srv.write(FrameEncoder.goAway(a.id, Http2ErrorCode.HTTP_1_1_REQUIRED.code, ByteArray(0)))
            runCurrent()
            srv.write(FrameEncoder.goAway(a.id, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
            runCurrent()
            assertEquals(Http2ErrorCode.HTTP_1_1_REQUIRED, client.goAwayCode)
            a.release()
        }

    /**
     * The core closes on a connection error at once, under the lock, while its Closed event may still wait for another
     * thread's dispatch: a response head refused in that gap fails with the connection's end, never with a made-up
     * stream reset (CANCEL).
     */
    @Test fun aResponseRefusedBeforeTheCloseIsDispatchedFailsWithTheConnectionsEnd() =
        runTest {
            val (client, server, _) = pair()
            client.get("/")
            runCurrent()
            val r = server.requests.receive()
            server.rt.holdDispatchForTest()
            // PING with a 4-byte payload: FRAME_SIZE_ERROR, a connection error (RFC 9113 section 6.7)
            server.rt.receiveWithoutDispatchForTest(byteArrayOf(0, 0, 4, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4))
            val e = assertFailsWith<Http2Exception> { r.respond(200) }
            assertIs<Http2Exception.ConnectionClosed>(e, "the connection's end, not $e")
            server.rt.releaseDispatchForTest()
            runCurrent()
        }

    /** A request on stream [id] whose field section (about 1.5 KB, literals only) is above a server's 1 KiB limit. */
    private fun oversizedRequest(id: Int): ByteArray {
        // :method GET, :scheme https, :path / (RFC 7541 appendix A), :authority without indexing, then a 1500-byte field
        val block =
            byteArrayOf(0x82.toByte(), 0x87.toByte(), 0x84.toByte(), 0x01) + hpackString("example.com") +
                byteArrayOf(0x00) + hpackString("x-big") + hpackString("b".repeat(1_500))
        return FrameEncoder.headers(id, block, true, true, -1)
    }

    /** A field section on stream [id] of literals without indexing (the server's HPACK table stays as the client left it). */
    private fun literalHeaders(
        id: Int,
        fields: List<Pair<String, String>>,
        endStream: Boolean,
    ): ByteArray {
        var block = ByteArray(0)
        for ((n, v) in fields) block += byteArrayOf(0x00) + hpackString(n) + hpackString(v)
        return FrameEncoder.headers(id, block, endStream, true, -1)
    }

    /**
     * Trailers that carry request pseudo-header fields, on a stream whose handler answered and released it while its
     * response was still queued: RFC 9113 section 8.1 makes them malformed, and they are no new request (which would run
     * a handler outside SETTINGS_MAX_CONCURRENT_STREAMS, section 5.1.2). Above our header list limit they do not end the
     * connection either.
     */
    @Test fun negative_trailersOnAReleasedStreamStartNoRequest() =
        runTest {
            val (_, server, _) =
                pair(
                    serverSettings =
                        http2Settings {
                            maxFieldSectionSize = 1_024
                        },
                )
            runCurrent()
            val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")
            val trailers =
                listOf(
                    listOf(":method" to "DELETE") + post.drop(1),
                    post + ("x-big" to "b".repeat(1_500)), // above the limit: no 431 on a stream that cannot take one
                )
            for ((i, t) in trailers.withIndex()) {
                val id = 1 + 2 * i
                server.rt.holdDispatchForTest()
                server.rt.receiveWithoutDispatchForTest(literalHeaders(id, post, endStream = false))
                server.rt.releaseDispatchForTest()
                val r = assertNotNull(server.requests.tryReceive().getOrNull())
                // answered and released before the writer ran: the response is still queued, the stream half-closed (local)
                r.respond(200, endStream = true)
                r.release()
                server.rt.holdDispatchForTest()
                server.rt.receiveWithoutDispatchForTest(literalHeaders(id, t, endStream = true))
                server.rt.releaseDispatchForTest()
                assertTrue(server.requests.tryReceive().isFailure, "trailers became a request")
            }
            server.rt.lock.withLock { assertFalse(server.rt.core.isClosed) }
        }

    /**
     * An oversized request (RFC 9113 section 8.2: answered 431) reset by the client in the same read: the stream is closed
     * before its event is dispatched, so no 431 can go. The dispatcher (here the test's thread, in a real server possibly
     * another stream's caller) does not fail, the stream is released and the connection lives on.
     */
    @Test fun oversizedRequestResetBeforeItsDispatchIsReleasedWithoutAnAnswer() =
        runTest {
            val (_, server, _) =
                pair(
                    serverSettings =
                        http2Settings {
                            maxFieldSectionSize = 1_024
                        },
                )
            runCurrent()
            server.rt.holdDispatchForTest()
            server.rt.receiveWithoutDispatchForTest(oversizedRequest(1) + FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
            server.rt.releaseDispatchForTest()
            runCurrent()
            server.rt.lock.withLock {
                assertEquals(0, server.rt.core.peerStreams, "the stream no longer counts toward our limit")
                assertFalse(server.rt.core.isClosed)
            }
        }

    /**
     * An oversized request from a client whose own SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 section 6.5.2) is too small for
     * the 431 head: the stream is reset instead, released, and the connection lives on.
     */
    @Test fun oversizedRequestToAClientThatCannotTakeThe431IsReset() =
        runTest {
            val (_, server, _) =
                pair(
                    clientSettings =
                        http2Settings {
                            maxFieldSectionSize = 8
                        },
                    serverSettings =
                        http2Settings {
                            maxFieldSectionSize = 1_024
                        },
                )
            runCurrent()
            server.rt.holdDispatchForTest()
            server.rt.receiveWithoutDispatchForTest(oversizedRequest(1))
            server.rt.releaseDispatchForTest()
            // (before the client reads the reset: stream 1 is one it never opened, which ends its side of this test's wiring)
            server.rt.lock.withLock {
                assertEquals(0, server.rt.core.peerStreams, "the stream no longer counts toward our limit")
                assertFalse(server.rt.core.isClosed)
            }
        }

    /**
     * RFC 9113 section 8.1: a server may answer before the whole request and then stop it with RST_STREAM NO_ERROR; the
     * client keeps the response (its content included, even when the reset arrives before the application read it) and
     * its sending stops without an error.
     */
    @Test fun completeResponseThenNoErrorResetKeepsTheResponse() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            val body = ByteChannel()
            val sending = backgroundScope.async { s.sendBody(body, stallMillis = null) { error("stall") } }
            runCurrent()
            srv.write(
                srv.headers(s.id, listOf(":status" to "200"), endStream = false),
                FrameEncoder.data(s.id, "early".encodeToByteArray(), 0, 5, true),
                FrameEncoder.rstStream(s.id, Http2ErrorCode.NO_ERROR.code),
            )
            runCurrent()
            assertEquals(200, s.response().status)
            assertEquals("early", s.body.readAll().decodeToString())
            body.writeFully(ByteArray(1000))
            body.close()
            sending.await() // returns quietly: the server asked us to stop, without an error
            s.release()
        }

    /**
     * A reset with an error after the response's END_STREAM (the server's handler released the stream with the request
     * still coming): the request's sending fails, but the response that arrived complete stays complete, even when the
     * reset is dispatched before the application read the content.
     */
    @Test fun completeResponseThenErrorResetKeepsTheBody() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            val body = ByteChannel()
            val sending = backgroundScope.async { runCatching { s.sendBody(body, stallMillis = null) { error("stall") } } }
            runCurrent()
            srv.write(
                srv.headers(s.id, listOf(":status" to "200"), endStream = false),
                FrameEncoder.data(s.id, "early".encodeToByteArray(), 0, 5, true),
                FrameEncoder.rstStream(s.id, Http2ErrorCode.CANCEL.code),
            )
            runCurrent()
            assertEquals(200, s.response().status)
            assertEquals("early", s.body.readAll().decodeToString())
            body.close()
            assertIs<Http2Exception.StreamReset>(sending.await().exceptionOrNull())
            s.release()
        }

    /**
     * The peer's reset closes the stream in the core while its event is still waiting for another thread's dispatch, and
     * the body's sender reaches its END_STREAM in that gap: the core refuses ("stream 1 is closed"). That refusal must
     * never become the stream's failure: the sender waits for the reset's event and the call fails with the reset
     * (found by the integration matrix: an IllegalStateException reached the application).
     */
    @Test fun negative_bodyEndAfterAPendingResetFailsWithTheReset() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            runCurrent()
            client.rt.beforeEndStreamForTest = {
                client.rt.beforeEndStreamForTest = null
                client.rt.holdDispatchForTest()
                client.rt.receiveWithoutDispatchForTest(FrameEncoder.rstStream(s.id, Http2ErrorCode.HTTP_1_1_REQUIRED.code))
            }
            // a body whose end comes after its last bytes: it ends with the empty DATA frame, where the hook runs
            val body = ByteChannel()
            val sending =
                backgroundScope.async {
                    runCatching { s.sendBody(body, stallMillis = null) { error("stall") } }
                }
            body.writeFully("x".encodeToByteArray())
            body.flush()
            runCurrent()
            body.close()
            runCurrent()
            client.rt.releaseDispatchForTest()
            runCurrent()
            val sent = sending.await().exceptionOrNull()
            assertIs<Http2Exception.StreamReset>(sent, "the sender fails with the reset, not the core's refusal: $sent")
            val e = assertFailsWith<Http2Exception.StreamReset> { s.response() }
            assertEquals(Http2ErrorCode.HTTP_1_1_REQUIRED, e.code)
            s.release()
        }

    @Test fun refusedStreamIsNotProcessed() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            val a = client.get()
            runCurrent()
            srv.write(FrameEncoder.rstStream(a.id, Http2ErrorCode.REFUSED_STREAM.code))
            val e = assertFailsWith<Http2Exception.StreamReset> { a.response() }
            assertTrue(e.notProcessed) // section 8.7: REFUSED_STREAM means nothing was processed
            a.release()
        }

    @Test fun negative_pushPromiseIsProtocolError() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings(0x4 to 65_535L)
            val client = deferred.await()
            val a = client.get()
            runCurrent()
            srv.read() // our SETTINGS (ENABLE_PUSH = 0) and the request
            srv.write(FrameEncoder.settingsAck())
            runCurrent()
            srv.write(
                FrameEncoder.pushPromise(
                    a.id,
                    2,
                    srv.hpack.encode(
                        listOf(
                            ":method" to "GET",
                            ":scheme" to "https",
                            ":authority" to "example.com",
                            ":path" to "/x",
                        ),
                    ),
                    true,
                ),
            )
            runCurrent()
            // RFC 9113 sections 6.6, 8.4: SETTINGS_ENABLE_PUSH = 0 was acknowledged, so PUSH_PROMISE is a connection error
            val e = assertFailsWith<Http2Exception.ConnectionClosed> { a.response() }
            assertEquals(Http2ErrorCode.PROTOCOL_ERROR, e.code)
            val goAway = srv.read().filterIsInstance<Frame.GoAway>().single()
            assertEquals(Http2ErrorCode.PROTOCOL_ERROR.code, goAway.errorCode)
            a.release()
        }

    /**
     * A transport failure the engine maps to a connection error (RFC 9113 section 9.2.1: a TLS renegotiation is a connection
     * error of type PROTOCOL_ERROR): GOAWAY with that code goes out on the output, which still works, and the streams fail
     * with the code and the transport's reason, not as a lost connection.
     */
    @Test fun negative_transportFailureMappedToAConnectionErrorSendsGoAway() =
        runTest {
            class Renegotiated : kotlinx.io.IOException("the peer attempted a TLS renegotiation")
            val w = Wire()
            val srv = RawServer(w)
            val deferred =
                backgroundScope.async {
                    H2ClientConnection.start(
                        w.toClient,
                        w.toServer,
                        Http2Settings.Default,
                        backgroundScope,
                        Duration.INFINITE,
                        { w.close() },
                        clock = clock(),
                        connectionErrorOf = { e ->
                            if (generateSequence(e) { it.cause }.any { it is Renegotiated }) Http2ErrorCode.PROTOCOL_ERROR else null
                        },
                    )
                }
            runCurrent()
            srv.settings()
            val client = deferred.await()
            val a = client.get()
            runCurrent()
            srv.read()
            w.toClient.cancel(Renegotiated()) // the TLS layer failed the input; the output stays open
            runCurrent()
            val e = assertFailsWith<Http2Exception.ConnectionClosed> { a.response() }
            assertEquals(Http2ErrorCode.PROTOCOL_ERROR, e.code)
            assertFalse(e.byPeer)
            assertTrue("renegotiation" in e.message.orEmpty(), "the reason reaches the call: ${e.message}")
            val goAway = srv.read().filterIsInstance<Frame.GoAway>().single()
            assertEquals(Http2ErrorCode.PROTOCOL_ERROR.code, goAway.errorCode)
            assertFalse(client.isUsable)
            a.release()
        }

    /**
     * The same on a server (RFC 9113 section 9.2.1: a client's TLS 1.2 renegotiation is a connection error of type
     * PROTOCOL_ERROR): GOAWAY with that code and the transport's reason goes out, not the INTERNAL_ERROR of a lost connection.
     */
    @Test fun negative_serverTransportFailureMappedToAConnectionErrorSendsGoAway() =
        runTest {
            class Renegotiated : kotlinx.io.IOException("the peer attempted a TLS renegotiation")
            val w = Wire()
            val server =
                H2ServerConnection.start(
                    w.toServer,
                    w.toClient,
                    Http2Settings.Default,
                    backgroundScope,
                    { w.close() },
                    clock(),
                    connectionErrorOf = { e ->
                        if (generateSequence(e) { it.cause }.any { it is Renegotiated }) Http2ErrorCode.PROTOCOL_ERROR else null
                    },
                )
            w.toServer.writeFully(H2.PREFACE)
            w.toServer.writeFully(FrameEncoder.settings(IntArray(0), LongArray(0)))
            w.toServer.flush()
            runCurrent()
            w.toServer.cancel(Renegotiated()) // the TLS layer failed the input; the output stays open
            runCurrent()
            val dec = FrameDecoder(H2.MAX_MAX_FRAME_SIZE)
            val buf = ByteArray(65_536)
            val frames = mutableListOf<Frame>()
            while (w.toClient.availableForReadCompat() > 0) {
                val n = w.toClient.readAvailable(buf, 0, buf.size)
                var p = 0
                while (p < n) {
                    p += dec.feed(buf, p, n - p)
                    while (true) frames += dec.next() ?: break
                }
            }
            val goAway = frames.filterIsInstance<Frame.GoAway>().single()
            assertEquals(Http2ErrorCode.PROTOCOL_ERROR.code, goAway.errorCode)
            assertTrue("renegotiation" in goAway.debug.decodeToString(), "the reason goes out as debug data")
        }

    @Test fun negative_pingTimeoutClosesConnection() =
        runTest {
            val (srv, deferred) = raw(pingInterval = 1.seconds)
            srv.settings()
            val client = deferred.await()
            val a = client.get()
            runCurrent()
            // the server reads but never answers our PINGs: one interval to the first PING, one more to see it unanswered
            advanceTimeBy(2_100)
            runCurrent()
            assertTrue(srv.read().any { it is Frame.Ping && !it.ack })
            val e = assertFailsWith<Http2Exception.ConnectionClosed> { a.response() }
            assertTrue("PING" in (e.message ?: ""), e.message)
            // the peer went silent: its own type, the message as before (callers tell it from our own close by type)
            val end = generateSequence<Throwable>(e) { it.cause }.filterIsInstance<ConnectionEndedException>().firstOrNull()
            assertIs<ConnectionEndedException.PeerUnresponsive>(end, "$e")
            assertTrue(end.message!!.startsWith("no PING acknowledgement within"), end.message)
            assertTrue(client.isClosed || !client.isUsable)
            a.release()
        }

    @Test fun negative_aTransportThePeerEndedIsPeerClosed() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            val a = client.get()
            runCurrent()
            srv.w.toClient.close() // the peer's FIN: the input ends where a response was expected
            runCurrent()
            val e = assertFailsWith<Http2Exception.ConnectionClosed> { a.response() }
            val end = generateSequence<Throwable>(e) { it.cause }.filterIsInstance<ConnectionEndedException>().firstOrNull()
            assertIs<ConnectionEndedException.PeerClosed>(end, "$e")
            assertEquals("the peer closed the connection", end.message)
            assertIs<kotlinx.io.IOException>(end) // what a catch (e: IOException) took before still takes it
            a.release()
        }

    /** How the END_STREAM a stream queued last is dropped before the writer wrote it ([queuedEndWaitEnds]). */
    private enum class QueuedEndDrop {
        /** The transport fails under a writer that has not taken it yet (held). */
        LossUnderTheWriter,

        /** The writer takes it and its write fails: the transport under it is gone. */
        FailedWrite,

        /** The server's RST_STREAM NO_ERROR after its complete response (RFC 9113 section 8.1) drops it from the queue. */
        PeerReset,
    }

    /**
     * A stream that ended both ways (the server's END_STREAM read, ours queued) whose END_STREAM is dropped before the
     * writer wrote it ([drop]): [H2ClientStream.awaitQueuedWritten] returns then, as for a stream that failed. Before, the
     * drop took the stream's queue without waking the wait (a stream complete both ways is not failed, so nothing counted),
     * and the wait ran out its caller's bound instead: a WebSocket over HTTP/2 held the engine's close for its 5 s close
     * wait (ClientH2WebSocketTest.refusedStreamWebSocketGoesAgain, CI on Windows). Virtual time: the wait itself has no
     * bound, so a wait that is not woken never ends.
     */
    private fun queuedEndWaitEnds(drop: QueuedEndDrop) =
        runTest {
            val (client, server, w) = pair()
            val serverRelease = CompletableDeferred<Unit>()
            backgroundScope.serve(server) { r ->
                r.respond(200)
                r.sendBody(ByteReadChannel.Empty) // the server's END_STREAM
                // held open (a WebSocket server reading to the client's end): its release after a complete response stops
                // the client's side with RST_STREAM NO_ERROR (RFC 9113 section 8.1)
                serverRelease.await()
            }
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            assertEquals(200, s.response().status)
            assertTrue(s.awaitServerEnd(), "the server's END_STREAM")
            val held = CompletableDeferred<Unit>()
            if (drop == QueuedEndDrop.FailedWrite) {
                w.toServer.cancel(IOException("the transport is gone")) // the next write fails
            } else {
                client.writerPassForTest = { held.await() } // the writer stops before it takes the next frame
            }
            s.sendBody(ByteReadChannel.Empty, stallMillis = null) { error("no stall") } // our END_STREAM, queued
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { s.awaitQueuedWritten() }
            assertFalse(waiting.isCompleted, "our END_STREAM is still queued")
            when (drop) {
                QueuedEndDrop.LossUnderTheWriter -> {
                    w.toClient.cancel(IOException("the transport is gone")) // the input fails
                }

                QueuedEndDrop.PeerReset -> {
                    serverRelease.complete(Unit)
                }

                QueuedEndDrop.FailedWrite -> {}
            }
            runCurrent()
            assertEquals(drop == QueuedEndDrop.PeerReset, client.isUsable, "lost unless only the stream was reset")
            advanceTimeBy(10.seconds)
            runCurrent()
            assertTrue(waiting.isCompleted, "the wait ended with the drop")
            waiting.await()
            s.release()
            held.complete(Unit)
            serverRelease.complete(Unit)
        }

    @Test fun negative_aQueuedEndWaitEndsWhenTheTransportFailsUnderTheWriter() = queuedEndWaitEnds(QueuedEndDrop.LossUnderTheWriter)

    @Test fun negative_aQueuedEndWaitEndsWhenTheWriteOfTheEndFails() = queuedEndWaitEnds(QueuedEndDrop.FailedWrite)

    @Test fun negative_aQueuedEndWaitEndsWhenThePeerResetsTheStream() = queuedEndWaitEnds(QueuedEndDrop.PeerReset)

    @Test fun healthCheckIsAnsweredOrTimesOut() =
        runTest {
            val (client, _, _) = pair()
            assertTrue(client.checkHealth(1_000))
            val (srv, deferred) = raw()
            srv.settings()
            val silent = deferred.await()
            runCurrent()
            // the raw server reads but answers no PING: false once the bound has passed (virtual time)
            assertFalse(silent.checkHealth(1_000))
        }

    @Test fun concurrentHealthChecksShareOnePing() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            runCurrent()
            srv.read()
            val checks = (1..40).map { backgroundScope.async { client.checkHealth(1_000) } }
            runCurrent()
            val pings = srv.read().filterIsInstance<Frame.Ping>().filter { !it.ack }
            assertEquals(1, pings.size, "one PING for forty concurrent checks")
            srv.write(FrameEncoder.ping(true, pings.single().payload))
            runCurrent()
            assertTrue(checks.all { it.await() })
        }

    /** The check's owner is cancelled: the callers sharing it get no verdict, so one of them checks again (no false "dead"). */
    @Test fun cancelledHealthCheckOwnerGivesNoVerdict() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            runCurrent()
            srv.read()
            val owner = backgroundScope.async { client.checkHealth(1_000) }
            runCurrent()
            val sharer = backgroundScope.async { client.checkHealth(1_000) }
            runCurrent()
            owner.cancel()
            runCurrent()
            // the sharer sent its own PING: answer every PING written so far
            for (p in srv.read().filterIsInstance<Frame.Ping>().filter { !it.ack }) srv.write(FrameEncoder.ping(true, p.payload))
            runCurrent()
            assertTrue(sharer.await(), "an answered PING, not the cancelled owner's 'no', decides")
        }

    @Test fun pingAnsweredKeepsTheConnection() =
        runTest {
            val (client, server, _) = pair(pingInterval = 1.seconds)
            backgroundScope.serve(server) { r -> r.respond(200, endStream = true) }
            advanceTimeBy(10_000)
            runCurrent()
            assertTrue(client.isUsable)
            val s = client.get()
            assertEquals(200, s.response().status)
            s.release()
        }

    /**
     * A server that stops reading while our writer is blocked on the transport: once the connection is over (here a
     * connection error), the client closes the transport within a bound instead of waiting for the writer for good (the
     * connection, its socket and its slot in the pool would stay).
     */
    @Test fun negative_finalDrainToAServerThatStoppedReadingIsBounded() =
        runTest {
            val (srv, deferred) = raw()
            // windows that let the body go as fast as the client writes it (RFC 9113 sections 6.5.2, 6.9)
            srv.settings(4 to Int.MAX_VALUE.toLong())
            srv.write(FrameEncoder.windowUpdate(0, Int.MAX_VALUE - 65_535))
            val client = deferred.await()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            backgroundScope.launch {
                runCatching { s.sendBody(ByteReadChannel(ByteArray(8 shl 20)), stallMillis = null) { error("stall") } }
            }
            runCurrent() // the writer fills the transport (the server reads nothing) and waits in it
            // PING with a 4-byte payload: FRAME_SIZE_ERROR, a connection error (RFC 9113 section 6.7)
            srv.write(byteArrayOf(0, 0, 4, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4))
            runCurrent()
            assertFalse(client.isClosed, "the writer still waits in the transport")
            advanceTimeBy(3_000)
            runCurrent()
            assertTrue(client.isClosed, "the transport was closed within the bound")
        }

    /**
     * A stream reserved before the transport failed and opened after it fails with that failure, not with "the connection is
     * going away" (the GOAWAY this side sends at the loss): over TLS 1.3 the client's handshake completes before the server
     * checks its certificate, and the server's certificate_required alert ends the input as the request opens its stream.
     */
    @Test fun negative_aStreamOpenedAfterTheTransportFailedNamesTheFailure() =
        runTest {
            val w = Wire()
            val srv = RawServer(w)
            val client =
                H2ClientConnection.start(w.toClient, w.toServer, Http2Settings.Default, backgroundScope, Duration.INFINITE, {
                    w.close()
                }, clock = clock())
            srv.settings()
            runCurrent()
            assertTrue(client.tryReserve())
            val alert = IOException("TLS alert received from the peer: certificate_required (116)")
            w.toClient.cancel(alert)
            runCurrent()
            assertFalse(client.isUsable)
            val e =
                assertFailsWith<Http2Exception.ConnectionClosed> {
                    client.open("GET", "https", "example.com", "/", get, endStream = true)
                }
            assertTrue(e.message.orEmpty().startsWith("the connection was lost: "), e.message)
            assertTrue(e.message.orEmpty().endsWith("certificate_required (116)"), e.message)
            assertTrue(generateSequence<Throwable>(e) { it.cause }.any { it === alert }, "the transport's failure under $e")
            assertTrue(e.notProcessed, "the stream never went out")
            assertTrue(e.byPeer, "a transport that failed under us is the peer's or the path's end")
            client.unreserve()
        }

    /**
     * A loss told in order (the transport is sound: a peer that stopped answering PINGs, a fault of this side) is not the
     * peer's end: the streams' ConnectionClosed says byPeer = false, as does the connection's [H2ClientConnection.closeCause].
     */
    @Test fun negative_aLossInOrderIsNotByThePeer() =
        runTest {
            val w = Wire()
            val srv = RawServer(w)
            val client =
                H2ClientConnection.start(w.toClient, w.toServer, Http2Settings.Default, backgroundScope, Duration.INFINITE, {
                    w.close()
                }, clock = clock())
            srv.settings()
            runCurrent()
            val s = client.get()
            runCurrent()
            val silent = ConnectionEndedException.PeerUnresponsive("no PING acknowledgement within 1000 ms")
            client.abortInOrder(silent)
            runCurrent()
            val e = assertFailsWith<Http2Exception.ConnectionClosed> { s.response() }
            assertFalse(e.byPeer, "$e")
            assertEquals("the connection was lost: no PING acknowledgement within 1000 ms", e.message)
            val ended = assertIs<Http2Exception.ConnectionClosed>(client.closeCause)
            assertFalse(ended.byPeer, "$ended")
            s.release()
        }

    /** The same after the connection ended by its own error (a peer's malformed frame): the stream names that end. */
    @Test fun negative_aStreamOpenedAfterTheConnectionEndedNamesTheEnd() =
        runTest {
            val w = Wire()
            val srv = RawServer(w)
            val client =
                H2ClientConnection.start(w.toClient, w.toServer, Http2Settings.Default, backgroundScope, Duration.INFINITE, {
                    w.close()
                }, clock = clock())
            srv.settings()
            runCurrent()
            assertTrue(client.tryReserve())
            // a PING on stream 1: a connection error of type PROTOCOL_ERROR (RFC 9113 section 6.7)
            srv.write(byteArrayOf(0, 0, 8, 6, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0))
            runCurrent()
            assertFalse(client.isUsable)
            val e =
                assertFailsWith<Http2Exception.ConnectionClosed> {
                    client.open("GET", "https", "example.com", "/", get, endStream = true)
                }
            assertEquals(Http2ErrorCode.PROTOCOL_ERROR, e.code, e.message)
            assertTrue(e.message.orEmpty().startsWith("the connection ended (PROTOCOL_ERROR)"), e.message)
            assertTrue(e.notProcessed, "the stream never went out")
            client.unreserve()
        }

    /**
     * [H2Runtime.lost] in order on a connection that ended already (its own GOAWAY still to be written): nothing is closed at
     * once, which would cut that GOAWAY and the TLS close behind it; the writer drains it and closes the transport in order.
     */
    @Test fun lostInOrderAfterTheEndLeavesTheCloseToTheWriter() =
        runTest {
            val closes = TransportCloses()
            val (srv, deferred) = raw(closes = closes)
            srv.settings()
            val client = deferred.await()
            runCurrent()
            srv.read()
            client.rt.goAwayNow(Http2ErrorCode.PROTOCOL_ERROR) // the core ends; its GOAWAY is queued, not written yet
            client.abortInOrder(IllegalStateException("a fault of ours after the end"))
            assertEquals(0, closes.hard, "not closed hard at once")
            runCurrent()
            val goAways = srv.read().filterIsInstance<Frame.GoAway>()
            assertEquals(listOf(Http2ErrorCode.PROTOCOL_ERROR.code), goAways.map { it.errorCode }, "one GOAWAY, the first one's")
            assertEquals(1, closes.graceful, "closed in order behind it")
            advanceTimeBy(3_000)
            runCurrent()
            assertEquals(0, closes.hard, "and not hard after the bound either")
        }

    /**
     * The GOAWAY of [H2Runtime.lost] in order whose dispatch throws (an engine callback) while the writer is stuck in a
     * transport the server no longer reads: the call fails with it, and the transport is still closed hard within the
     * bound, not left open with the writer.
     */
    @Test fun negative_lostInOrderWhoseGoAwayDispatchThrowsStillClosesTheTransport() =
        runTest {
            val closes = TransportCloses()
            var armed = false
            val (srv, deferred) = raw(closes = closes, onChange = { if (armed) throw IllegalStateException("callback") })
            // windows that let the body go as fast as the client writes it (RFC 9113 sections 6.5.2, 6.9)
            srv.settings(4 to Int.MAX_VALUE.toLong())
            srv.write(FrameEncoder.windowUpdate(0, Int.MAX_VALUE - 65_535))
            val client = deferred.await()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            backgroundScope.launch {
                runCatching { s.sendBody(ByteReadChannel(ByteArray(8 shl 20)), stallMillis = null) { error("stall") } }
            }
            runCurrent() // the writer fills the transport (the server reads nothing) and waits in it
            armed = true
            assertFailsWith<IllegalStateException> { client.abortInOrder(IllegalStateException("a fault of ours")) }
            armed = false
            runCurrent()
            assertEquals(0, closes.hard + closes.graceful, "the writer still waits in the transport")
            advanceTimeBy(3_000)
            runCurrent()
            assertEquals(1, closes.hard, "closed hard within the bound")
        }

    @Test fun negative_serverHpackBombFailsTheRequestOnly() =
        runTest {
            val (srv, deferred) = raw()
            srv.settings()
            val client = deferred.await()
            val a = client.get()
            runCurrent()
            // one 4000-byte entry in the dynamic table, then referenced 100 times: 15 bytes on the wire, 400 KB decoded, above
            // our 64 KiB SETTINGS_MAX_HEADER_LIST_SIZE (RFC 9113 section 10.5.1)
            val block = byteArrayOf(0x88.toByte(), 0x40) + hpackString("x-bomb") + hpackString("b".repeat(4000)) // RFC 7541 section 6.2.1
            srv.write(FrameEncoder.headers(a.id, block, false, true, -1))
            runCurrent()
            a.response()
            val b = client.get()
            runCurrent()
            val index = 62 // the newest dynamic entry (RFC 7541 section 2.3.3)
            val bomb = byteArrayOf(0x88.toByte()) + ByteArray(100) { (0x80 or index).toByte() } // :status 200, then x-bomb x100
            srv.write(FrameEncoder.headers(b.id, bomb, true, true, -1))
            runCurrent()
            assertFailsWith<Http2Exception.FieldSectionTooLarge> { b.response() }
            assertTrue(client.isUsable, "a field section too large fails its request, not the connection")
            a.release()
            b.release()
        }

    /**
     * Only the core's own refusal of a sender's call means "the stream ended under us". An IllegalStateException out of the
     * event dispatch that follows the call (here the engine's `onChange` callback, run by the sender's thread because the
     * event was waiting when its call returned) is not one: taken for a refusal, the sender waited for a stream failure that
     * never came, or sent the chunk the core had already taken a second time.
     */
    @Test fun negative_dispatchFailureIsNotTakenForTheCoresRefusal() =
        runTest {
            var armed = false
            val w = Wire()
            val server = H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, clock())
            val client =
                H2ClientConnection.start(
                    w.toClient,
                    w.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w.close() },
                    onChange = { if (armed) throw IllegalStateException("from onChange") },
                    clock = clock(),
                )
            val got =
                backgroundScope.async {
                    runCatching {
                        server.requests
                            .receive()
                            .body
                            .readAll()
                    }
                }
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            runCurrent()
            // a SETTINGS from the server whose event (SettingsChanged, which calls onChange) waits for the next dispatcher; the
            // server takes the client's ACK of it as one of its own SETTINGS (an unexpected ACK is PROTOCOL_ERROR)
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.settings(IntArray(0), LongArray(0)))
            server.rt.lock.withLock { server.rt.core.settingsUnacked++ }
            armed = true
            val e =
                withTimeout(10.seconds) {
                    assertFailsWith<IllegalStateException> {
                        s.sendBody(ByteReadChannel("once".encodeToByteArray()), stallMillis = null) { error("stall") }
                    }
                }
            assertEquals("from onChange", e.message)
            armed = false
            runCurrent()
            // the chunk went out once; the stream was then reset (the sender failed), so the body is not complete
            assertIs<Http2Exception.StreamReset>(got.await().exceptionOrNull())
            s.release()
        }

    /**
     * A release is the only call that gives a stream back: when an engine callback throws in the event dispatch that
     * follows its reset (here `onChange`, for an event that was waiting), the exception reaches the caller, and the core,
     * the stream map and the slot still get the stream back. Otherwise the slot is held for the connection's life.
     */
    @Test fun negative_aReleaseWhoseResetDispatchThrowsStillReturnsTheStream() =
        runTest {
            var armed = false
            val w = Wire()
            H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, clock())
            val client =
                H2ClientConnection.start(
                    w.toClient,
                    w.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w.close() },
                    onChange = {
                        if (armed) {
                            armed = false
                            throw IllegalStateException("from onChange")
                        }
                    },
                    clock = clock(),
                )
            runCurrent()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            runCurrent()
            // a SETTINGS from the server whose event (SettingsChanged, which calls onChange) waits for the next dispatcher:
            // the release's reset
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.settings(IntArray(0), LongArray(0)))
            armed = true
            val e = assertFailsWith<IllegalStateException> { s.release() }
            assertEquals("from onChange", e.message)
            assertEquals(0, client.reservedStreams, "the slot came back")
            client.rt.lock.withLock { assertEquals(0, client.rt.core.activeStreams, "the core released the stream") }
            s.release() // a later call releases nothing twice
            assertEquals(0, client.reservedStreams)
        }

    /**
     * Every step of a release runs however many throw: here `onChange` throws in the reset's dispatch, in the core
     * release's dispatch (a second SETTINGS was waiting) and in the unreserve. The first exception is the one thrown, the
     * later ones are suppressed under it in order, and the stream still leaves the core and gives its slot back.
     */
    @Test fun negative_aReleaseKeepsItsFirstExceptionAndRunsEveryStepAfterSeveral() =
        runTest {
            var armed = false
            var thrown = 0
            val w = Wire()
            H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, clock())
            val client =
                H2ClientConnection.start(
                    w.toClient,
                    w.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w.close() },
                    onChange = { if (armed) throw IllegalStateException("from onChange ${++thrown}") },
                    clock = clock(),
                )
            runCurrent()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            runCurrent()
            // two SETTINGS whose events wait for the next dispatchers: the reset's and the core release's
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.settings(IntArray(0), LongArray(0)))
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.settings(IntArray(0), LongArray(0)))
            armed = true
            val e = assertFailsWith<IllegalStateException> { s.release() }
            armed = false
            assertEquals("from onChange 1", e.message)
            assertEquals(listOf("from onChange 2", "from onChange 3"), e.suppressedExceptions.map { it.message })
            assertEquals(0, client.reservedStreams, "the slot came back")
            client.rt.lock.withLock { assertEquals(0, client.rt.core.activeStreams, "the core released the stream") }
        }

    /**
     * A callback's CancellationException first does not hide a real failure after it: the first exception that is not a
     * cancellation is thrown, the cancellations before and after it are suppressed under it in order.
     */
    @Test fun negative_aReleaseThrowsItsFirstRealFailureOverAnEarlierCancellation() =
        runTest {
            var armed = false
            var thrown = 0
            val w = Wire()
            H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, clock())
            val client =
                H2ClientConnection.start(
                    w.toClient,
                    w.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w.close() },
                    onChange = {
                        if (armed) {
                            val n = ++thrown
                            throw if (n == 2) IllegalStateException("from onChange $n") else CancellationException("from onChange $n")
                        }
                    },
                    clock = clock(),
                )
            runCurrent()
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", get, endStream = false)
            runCurrent()
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.settings(IntArray(0), LongArray(0)))
            client.rt.receiveWithoutDispatchForTest(FrameEncoder.settings(IntArray(0), LongArray(0)))
            armed = true
            val e = assertFailsWith<IllegalStateException> { s.release() }
            armed = false
            assertEquals("from onChange 2", e.message)
            assertEquals(listOf("from onChange 1", "from onChange 3"), e.suppressedExceptions.map { it.message })
            assertTrue(e.suppressedExceptions.all { it is CancellationException })
            assertEquals(0, client.reservedStreams, "the slot came back")
            client.rt.lock.withLock { assertEquals(0, client.rt.core.activeStreams, "the core released the stream") }
        }

    /**
     * The server side of the same: a handler's release whose reset dispatch runs the engine's [PriorityPolicy] (a
     * PRIORITY_UPDATE that was waiting), which throws. The stream still leaves the core and the connection's open
     * requests, so the connection can become idle.
     */
    @Test fun negative_aServerReleaseWhoseResetDispatchThrowsStillReturnsTheStream() =
        runTest {
            val (_, server, _) = pair()
            runCurrent()
            val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")
            server.rt.holdDispatchForTest()
            server.rt.receiveWithoutDispatchForTest(literalHeaders(1, post, endStream = false))
            server.rt.releaseDispatchForTest()
            val r = assertNotNull(server.requests.tryReceive().getOrNull())
            r.schedule(
                3,
                false,
                object : PriorityPolicy {
                    override fun parse(value: String): Int = 6

                    override fun signal(
                        urgency: Int,
                        incremental: Boolean,
                        seq: Long,
                    ): Unit = throw IllegalStateException("from the policy")
                },
            )
            assertEquals(1, server.openRequests.value)
            server.rt.receiveWithoutDispatchForTest(FrameEncoder.priorityUpdate(1, "u=3"))
            val e = assertFailsWith<IllegalStateException> { r.release() }
            assertEquals("from the policy", e.message)
            assertEquals(0, server.openRequests.value, "the request no longer counts as open")
            server.rt.lock.withLock { assertEquals(0, server.rt.core.peerStreams, "the core released the stream") }
            r.release()
            assertEquals(0, server.openRequests.value)
        }

    /**
     * A request handed to a receiver of [H2ServerConnection.requests] that is cancelled while being resumed (kotlinx.coroutines'
     * prompt cancellation) goes back to the queue: the next receiver gets it and answers it, and it is released once.
     */
    @Test fun negative_aRequestReceiverCancelledWhileBeingResumedLosesNoRequest() =
        runTest {
            val (client, server, _) = pair()
            val steps = StepDispatcher()
            val receiver = backgroundScope.launch(steps, start = CoroutineStart.UNDISPATCHED) { server.requests.receive() }
            val s = client.get("/lost")
            runCurrent()
            val resumed = assertNotNull(steps.tasks.tryReceive().getOrNull(), "the request was not handed to the receiver")
            receiver.cancel()
            resumed.run()
            while (!receiver.isCompleted) {
                steps.tasks
                    .tryReceive()
                    .getOrThrow()
                    .run()
            }
            assertTrue(receiver.isCancelled)
            runCurrent()
            val again = assertNotNull(server.requests.tryReceive().getOrNull(), "the request was lost")
            assertEquals("/lost", again.path)
            again.respond(204, endStream = true)
            assertEquals(204, s.response().status)
            again.release()
            runCurrent()
            assertEquals(0, server.openRequests.value)
            s.release()
        }

    /** Once the connection ended the request cannot go back to the queue: it is released, and nothing counts as open. */
    @Test fun anUndeliveredRequestOfAnEndedConnectionIsReleased() =
        runTest {
            val (client, server, _) = pair()
            val steps = StepDispatcher()
            val receiver = backgroundScope.launch(steps, start = CoroutineStart.UNDISPATCHED) { server.requests.receive() }
            client.get("/lost")
            runCurrent()
            val resumed = assertNotNull(steps.tasks.tryReceive().getOrNull())
            receiver.cancel()
            server.abort(IOException("gone"))
            runCurrent()
            resumed.run()
            while (!receiver.isCompleted) {
                steps.tasks
                    .tryReceive()
                    .getOrThrow()
                    .run()
            }
            runCurrent()
            assertEquals(0, server.openRequests.value, "the undelivered request still counts as open")
        }

    /** Requests nobody received before the connection ended are released at its close: openRequests reaches 0. */
    @Test fun negative_requestsNeverReceivedAreReleasedWhenTheConnectionEnds() =
        runTest {
            val (client, server, _) = pair()
            runCurrent() // the server's SETTINGS: the client may open two streams
            client.get("/a")
            client.get("/b")
            runCurrent()
            assertEquals(2, server.openRequests.value)
            server.abort(IOException("gone"))
            runCurrent()
            server.awaitClosed()
            assertEquals(0, server.openRequests.value, "requests left in the queue still count as open")
            assertTrue(server.requests.tryReceive().isClosed)
        }

    /** A dispatcher whose tasks wait in [tasks] until the test runs them. */
    private class StepDispatcher : CoroutineDispatcher() {
        val tasks = Channel<Runnable>(Channel.UNLIMITED)

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            tasks.trySend(block)
        }
    }
}

/** An RFC 7541 string literal without Huffman coding: a 7-bit prefixed length (section 5.1), then the octets. */
private fun hpackString(v: String): ByteArray {
    val out = ArrayList<Byte>()
    var n = v.length
    if (n < 127) {
        out += n.toByte()
    } else {
        out += 127
        n -= 127
        while (n >= 128) {
            out += ((n and 0x7f) or 0x80).toByte()
            n = n ushr 7
        }
        out += n.toByte()
    }
    return out.toByteArray() + v.encodeToByteArray()
}

/** Bytes readable without suspending. */
@OptIn(io.ktor.utils.io.InternalAPI::class)
private fun ByteReadChannel.availableForReadCompat(): Int = readBuffer.let { if (it.exhausted()) 0 else 1 }
