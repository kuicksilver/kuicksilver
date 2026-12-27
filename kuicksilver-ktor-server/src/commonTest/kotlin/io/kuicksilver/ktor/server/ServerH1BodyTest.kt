// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpStatusCode
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.engine.connector
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.request.path
import io.ktor.server.request.receiveChannel
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.http1.PeerTruncation
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Request bodies through the engine, on real sockets: what a body that stops arriving is answered with, and what happens
 * to a body the handler does not read. The deadline itself is covered on virtual time by `h1.H1PipelineBodyTimeoutTest`.
 */
class ServerH1BodyTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun plainServer(
        idleSeconds: Int = 1,
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
        log: CapturedLog? = null,
        stepped: SteppedTestScope? = null,
        module: Application.() -> Unit,
        block: suspend (Int) -> Unit,
    ) {
        val server =
            kuicksilverServer(log, configure = {
                configure()
                seamsForTest = stepped?.seams
                tcp { idleTimeout = idleSeconds.seconds }
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
            }) {
                intercept(ApplicationCallPipeline.Setup) { if (call.request.path() == "/body") reached.send(Unit) }
                module()
            }
        server.startSuspend(false)
        try {
            block(
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port,
            )
        } finally {
            if (stepped == null) server.stopSuspend(100, 500) else stepped.pollsPass { server.stopSuspend(0, 0) }
        }
    }

    private val stalledPost = "POST /body HTTP/1.1\r\nHost: s\r\nContent-Length: 100\r\n\r\n0123456789"

    /** A request to `/body` reached its handler. */
    private val reached = Channel<Unit>(Channel.UNLIMITED)

    /**
     * What [call] returns, which sends [stalledPost]: once that is with its handler, the clock moves by what the server's deadline
     * for the body, 1 s, has left.
     */
    private suspend fun SteppedTestScope.timedOut(call: suspend () -> String): String {
        val answer = async { call() }
        reached.receive()
        val moves = launch { while (true) clock.advanceOverSeveral(clock.awaitTimerWithin(1.seconds)) }
        return answer.await().also { moves.cancel() }
    }

    /** The 408 has a fixed body: the exception's message ("No byte of the request body for 1s") is not sent. */
    @Test fun negative_bodyTimeout408HasAFixedBody() =
        steppedTest {
            plainServer(stepped = this, module = { routing { post("/body") { call.respondText(call.receiveText()) } } }) { port ->
                val r = timedOut { rawHttp(port, stalledPost, tls = null) }
                assertTrue(r.startsWith("HTTP/1.1 408 "), r)
                assertEquals("Request Timeout", r.substringAfter("\r\n\r\n"), r)
                assertTrue(r.contains("\r\nConnection: close\r\n"), r)
            }
        }

    /** An application that catches the failed read and answers 500 itself keeps its 500. */
    @Test fun applicationsOwn500AfterABodyTimeoutStays() =
        steppedTest {
            plainServer(stepped = this, module = {
                routing {
                    post("/body") {
                        try {
                            call.receiveText()
                            call.respondText("read")
                        } catch (_: Exception) {
                            call.respondText("app", status = HttpStatusCode.InternalServerError)
                        }
                    }
                }
            }) { port ->
                val r = timedOut { rawHttp(port, stalledPost, tls = null) }
                assertTrue(r.startsWith("HTTP/1.1 500 "), r)
                assertEquals("app", r.substringAfter("\r\n\r\n"), r)
            }
        }

    /** StatusPages runs first: its answer to the failed read stays, a 500 included. */
    @Test fun statusPagesAnswerToABodyTimeoutStays() =
        steppedTest {
            plainServer(stepped = this, module = {
                install(StatusPages) {
                    exception<Throwable> { call, _ -> call.respondText("pages", status = HttpStatusCode.InternalServerError) }
                }
                routing { post("/body") { call.respondText(call.receiveText()) } }
            }) { port ->
                val r = timedOut { rawHttp(port, stalledPost, tls = null) }
                assertTrue(r.startsWith("HTTP/1.1 500 "), r)
                assertEquals("pages", r.substringAfter("\r\n\r\n"), r)
            }
        }

    /**
     * Per request: a pipelined earlier request's own 500 stays a 500 and the later request whose body timed out gets its
     * 408. Before, a flag of the connection relabelled every 500 after a body timeout as 408. The later request is now
     * read only once the earlier response's head is out (it may say `Connection: close`, RFC 9112 section 9.6), so the
     * earlier handler can no longer wait for the later one's timeout: it fails right away.
     */
    @Test fun negative_earlierPipelinedRequestsOwn500IsNotRelabelled() =
        steppedTest {
            val log = CapturedLog()
            plainServer(log = log, stepped = this, module = {
                routing {
                    get("/first") { error("the first request fails on its own") }
                    post("/body") { call.receiveText() }
                }
            }) { port ->
                val r = timedOut { rawHttp(port, "GET /first HTTP/1.1\r\nHost: s\r\n\r\n" + stalledPost, tls = null) }
                assertTrue(r.startsWith("HTTP/1.1 500 "), r)
                assertTrue(r.contains("HTTP/1.1 408 "), r)
                log.assertLogged("ERROR", "Unhandled: GET - /first", "the first request fails on its own")
            }
        }

    /**
     * A body the handler does not read: one larger than 256 KiB (here 32 MiB) is not read to its end; the response says
     * `Connection: close` and the connection closes after it, as Go's net/http does past its 256 KiB, and the client still
     * reads the whole response after the server has closed (`connectionClosed`). Before, the pipeline waited for a reader
     * of the body that never came. That the server drains for a while before it closes, so a client that writes its whole
     * body first is not reset, is `UnreadBodyLingerJvmTest` (a blocking socket, JVM only).
     */
    @Test fun negative_largeUnreadBodyClosesTheConnection() =
        serverTest {
            val closed = CompletableDeferred<Unit>()
            val events =
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                object : KuicksilverServerEventListener() {
                    override fun connectionClosed(
                        protocol: io.ktor.http.HttpProtocolVersion,
                        remote: io.ktor.network.sockets.InetSocketAddress?,
                    ) {
                        closed.complete(Unit)
                    }
                }
            plainServer(
                idleSeconds = 30,
                configure = {
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    observability { eventListener = events }
                },
                module = { routing { post("/ignore") { call.respondText("ignored") } } },
            ) { port ->
                val size = 32 * 1024 * 1024
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    val w = socket.openWriteChannel(autoFlush = true)
                    val r = socket.openReadChannel()
                    w.writeStringUtf8("POST /ignore HTTP/1.1\r\nHost: s\r\nContent-Length: $size\r\n\r\n")
                    w.writeFully(ByteArray(size) { 'b'.code.toByte() })
                    w.flush()
                    withTimeout(15.seconds) { closed.await() }
                    val out = StringBuilder()
                    val b = ByteArray(8192)
                    withTimeout(10.seconds) {
                        while (true) {
                            val n = r.readAvailable(b, 0, b.size)
                            if (n < 0) break
                            out.append(b.decodeToString(0, n))
                        }
                    }
                    val text = out.toString()
                    assertTrue(text.startsWith("HTTP/1.1 200 "), text.take(200))
                    assertTrue(text.contains("\r\nConnection: close\r\n"), text.take(200))
                    assertTrue(text.endsWith("\r\n\r\nignored"), text.take(300))
                    socket.close()
                } finally {
                    selector.close()
                }
            }
        }

    /** A small body the handler does not read (10 KiB) is drained, and the next pipelined request is served. */
    @Test fun smallUnreadBodyKeepsTheConnection() =
        serverTest {
            plainServer(idleSeconds = 30, module = {
                routing {
                    post("/ignore") { call.respondText("ignored") }
                    get("/next") { call.respondText("next") }
                }
            }) { port ->
                val body = "b".repeat(10 * 1024)
                val r =
                    withTimeout(10.seconds) {
                        rawHttp(
                            port,
                            "POST /ignore HTTP/1.1\r\nHost: s\r\nContent-Length: ${body.length}\r\n\r\n$body" +
                                "GET /next HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                            tls = null,
                        )
                    }
                assertTrue(r.startsWith("HTTP/1.1 200 "), r)
                assertFalse(r.substringBefore("ignored").contains("Connection: close"), r)
                assertTrue(r.endsWith("next"), r)
            }
        }

    /** A body of exactly 256 KiB the handler does not read is drained in full: the cap is inclusive. */
    @Test fun unreadBodyOfExactlyTheCapKeepsTheConnection() =
        serverTest {
            plainServer(idleSeconds = 30, module = {
                routing {
                    post("/ignore") { call.respondText("ignored") }
                    get("/next") { call.respondText("next") }
                }
            }) { port ->
                val body = "b".repeat(256 * 1024)
                val r =
                    withTimeout(10.seconds) {
                        rawHttp(
                            port,
                            "POST /ignore HTTP/1.1\r\nHost: s\r\nContent-Length: ${body.length}\r\n\r\n$body" +
                                "GET /next HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                            tls = null,
                        )
                    }
                assertFalse(r.substringBefore("ignored").contains("Connection: close"), r)
                assertTrue(r.endsWith("next"), r)
            }
        }

    /**
     * A chunked body the handler has not read by its response (here 4 MiB, more than the channel to the handler holds,
     * so it cannot be complete then) is of unknown size: the response head says `Connection: close`, and the connection
     * ends after it, so a request pipelined after the body is not attempted. Before, the head promised keep-alive and the
     * connection closed after all once the drain passed 256 KiB.
     */
    @Test fun negative_unreadChunkedBodyClosesTheConnectionAsItsHeadSays() =
        serverTest {
            plainServer(idleSeconds = 30, module = {
                routing {
                    post("/ignore") { call.respondText("no", status = HttpStatusCode.Unauthorized) }
                    get("/next") { call.respondText("next") }
                }
            }) { port ->
                val chunk = "c".repeat(64 * 1024)
                val chunked = "10000\r\n$chunk\r\n".repeat(64) + "0\r\n\r\n"
                val r =
                    withTimeout(10.seconds) {
                        rawHttp(
                            port,
                            "POST /ignore HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n$chunked" +
                                "GET /next HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                            tls = null,
                        )
                    }
                assertTrue(r.startsWith("HTTP/1.1 401 "), r.take(200))
                assertTrue(r.contains("\r\nConnection: close\r\n"), r.take(200))
                assertFalse(r.contains("next"), "the pipelined request after the body was served: ${r.take(300)}")
            }
        }

    /**
     * RFC 9110 section 10.1.1: a request with content and `Expect: 100-continue` whose head alone determines no final
     * status gets "an immediate 100 (Continue) response". It goes out as the handler starts, before the handler reads or
     * answers (here it waits first, as an authentication round trip would); the client then sends its content, which the
     * server reads past the handler's answer, and the connection stays usable. Before, the 100 went out only when the
     * handler first read the content, so a handler that waited first held the client's content back for that long.
     */
    @Test fun expectContinueGets100BeforeTheHandlerReads() =
        serverTest {
            val handlerStarted = CompletableDeferred<Unit>()
            val answer = CompletableDeferred<Unit>()
            plainServer(idleSeconds = 30, module = {
                routing {
                    post("/deny") {
                        handlerStarted.complete(Unit)
                        answer.await()
                        call.respondText("no", status = HttpStatusCode.Forbidden)
                    }
                }
            }) { port ->
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    val w = socket.openWriteChannel(autoFlush = true)
                    val r = socket.openReadChannel()
                    w.writeStringUtf8("POST /deny HTTP/1.1\r\nHost: s\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n")
                    w.flush()
                    val continueLine = "HTTP/1.1 100 Continue\r\n\r\n"
                    val first = ByteArray(continueLine.length)
                    withTimeout(10.seconds) {
                        handlerStarted.await()
                        var got = 0
                        while (got < first.size) {
                            val n = r.readAvailable(first, got, first.size - got)
                            check(n > 0) { "the connection ended before 100 Continue" }
                            got += n
                        }
                    }
                    assertEquals(continueLine, first.decodeToString(), "100 Continue before the handler answered or read")
                    assertFalse(answer.isCompleted)
                    w.writeStringUtf8("abcdGET /next HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n")
                    w.flush()
                    answer.complete(Unit)
                    val out = StringBuilder()
                    val b = ByteArray(8192)
                    withTimeout(10.seconds) {
                        while (true) {
                            val n = r.readAvailable(b, 0, b.size)
                            if (n < 0) break
                            out.append(b.decodeToString(0, n))
                        }
                    }
                    val text = out.toString()
                    assertTrue(text.startsWith("HTTP/1.1 403 "), text.take(200))
                    assertTrue(text.contains("HTTP/1.1 404 "), "the request after the content was served: ${text.take(400)}")
                    socket.close()
                } finally {
                    selector.close()
                }
            }
        }

    /**
     * A final status the head alone determines goes out instead of `100 Continue` (RFC 9110 section 10.1.1, "an immediate
     * response with a final status code"): a Content-Length too large to process (413), a request a gateway forwarded from
     * early data that is not replayable (425). No 100 precedes it, and the connection ends without waiting for content the
     * client never sends.
     */
    @Test fun negative_aHeadDeterminedFinalStatusSendsNo100() =
        serverTest {
            plainServer(idleSeconds = 30, module = {
                routing { post("/upload") { call.respondText("body=" + call.receiveText()) } }
            }) { port ->
                for ((field, status) in listOf(
                    "Content-Length: 1000000000000000000" to " 413 ",
                    "Content-Length: 4\r\nEarly-Data: 1" to " 425 ",
                )) {
                    val r =
                        withTimeout(10.seconds) {
                            rawHttp(port, "POST /upload HTTP/1.1\r\nHost: s\r\nExpect: 100-continue\r\n$field\r\n\r\n", tls = null)
                        }
                    assertTrue(r.startsWith("HTTP/1.1$status"), "$field: $r")
                    assertFalse(r.contains("100 Continue"), "$field: $r")
                }
            }
        }

    /**
     * A request body the connection cut short fails the handler's reads with the cause, as on HTTP/2 and HTTP/3: the
     * application's own loop on `readAvailable` cannot take the cut upload for a whole one. The body channel was ktor-io's
     * `ByteChannel`, closed with the failure, whose `readAvailable` answers -1 once the failure is recorded before the read.
     * The cut cancels the handler too (the client is gone, the request incomplete: RFC 9112 section 8), so the client cuts
     * only once the handler has its body channel, and the handler polls and reads under `NonCancellable`: what it observes
     * is the read's failure, not its own cancellation. A cut that comes before the handler runs is the next test.
     */
    @Test fun negative_aCutUploadFailsTheHandlersReadAvailable() =
        serverTest {
            val entered = CompletableDeferred<Unit>()
            val outcome = CompletableDeferred<Result<Int>>()
            plainServer(idleSeconds = 30, module = {
                routing {
                    post("/upload") {
                        val body = call.receiveChannel()
                        entered.complete(Unit)
                        withContext(NonCancellable) {
                            // the failure recorded before the handler reads: the case where ktor-io answers -1
                            while (body.closedCause == null) yield()
                            outcome.complete(
                                runCatching {
                                    var total = 0
                                    val b = ByteArray(64)
                                    while (true) {
                                        val n = body.readAvailable(b, 0, b.size)
                                        if (n < 0) break
                                        total += n
                                    }
                                    total
                                },
                            )
                        }
                    }
                }
            }) { port ->
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    try {
                        val w = socket.openWriteChannel(autoFlush = true)
                        w.writeStringUtf8("POST /upload HTTP/1.1\r\nHost: s\r\nContent-Length: 100\r\n\r\n0123456789")
                        w.flush()
                        withTimeout(10.seconds) { entered.await() }
                        w.flushAndClose() // 10 of the 100 bytes, then the client's FIN
                        val result = withTimeout(10.seconds) { outcome.await() }
                        assertTrue(result.isFailure, "the handler read a cut upload to a clean end: ${result.getOrNull()} bytes")
                        val chain = generateSequence(result.exceptionOrNull()) { it.cause }.toList()
                        assertTrue(chain.any { it is PeerTruncation }, "the read failed with the cut: $chain")
                    } finally {
                        socket.close()
                    }
                } finally {
                    selector.close()
                }
            }
        }

    /**
     * A cut that arrives with the head (the body's first bytes and the client's FIN buffered together with it) is read to
     * its end before the handler runs: the handler is cancelled where it waits to run, none of the application runs, no
     * call ends as answered, nothing is sent, and the connection closes. The engine's hook holds the handler right before
     * it goes to the user dispatcher, the state it is in when the reader finishes first (`withContext` dispatches
     * cancellably, so a handler cancelled there never starts its block); only the pipeline's own failure can end the hold.
     */
    @Test fun negative_aCutBufferedWithTheHeadCancelsTheHandlerBeforeItRuns() =
        serverTest {
            val held = CompletableDeferred<Unit>()
            val heldCancelled = CompletableDeferred<CancellationException>()
            val reached = CompletableDeferred<Unit>()
            val answered = CompletableDeferred<String>()
            val closed = CompletableDeferred<Unit>()
            val events =
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                object : KuicksilverServerEventListener() {
                    override fun requestEnded(
                        protocol: io.ktor.http.HttpProtocolVersion,
                        call: io.ktor.server.application.ApplicationCall,
                        cause: Throwable?,
                    ) {
                        if (cause == null) answered.complete("${call.response.status()?.value}")
                    }

                    override fun connectionClosed(
                        protocol: io.ktor.http.HttpProtocolVersion,
                        remote: InetSocketAddress?,
                    ) {
                        closed.complete(Unit)
                    }
                }
            plainServer(
                idleSeconds = 30,
                configure = {
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    observability { eventListener = events }
                    h1BeforeApplicationForTest = {
                        held.complete(Unit)
                        try {
                            awaitCancellation()
                        } catch (e: CancellationException) {
                            heldCancelled.complete(e)
                            throw e
                        }
                    }
                },
                module = {
                    intercept(io.ktor.server.application.ApplicationCallPipeline.Setup) { reached.complete(Unit) }
                    routing { post("/upload") { call.respondText("never") } }
                },
            ) { port ->
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    try {
                        val w = socket.openWriteChannel(autoFlush = true)
                        val r = socket.openReadChannel()
                        w.writeStringUtf8("POST /upload HTTP/1.1\r\nHost: s\r\nContent-Length: 100\r\n\r\n0123456789")
                        w.flushAndClose() // with the head: 10 of the 100 bytes, then the client's FIN
                        val cancelled = withTimeout(10.seconds) { heldCancelled.await() }
                        val chain = generateSequence<Throwable>(cancelled) { it.cause }.toList()
                        assertTrue(chain.any { it is PeerTruncation }, "the held handler is cancelled with the cut: $chain")
                        val got = StringBuilder()
                        val rest =
                            withTimeout(10.seconds) {
                                runCatching {
                                    val b = ByteArray(1024)
                                    while (true) {
                                        val n = r.readAvailable(b, 0, b.size)
                                        if (n < 0) break
                                        got.append(b.decodeToString(0, n))
                                    }
                                }
                            }
                        assertEquals("", got.toString(), "an answer to a request the client cut short (read end: $rest)")
                        withTimeout(10.seconds) { closed.await() }
                    } finally {
                        socket.close()
                    }
                } finally {
                    selector.close()
                }
            }
            assertTrue(held.isCompleted, "the handler was not held")
            assertTrue(!reached.isCompleted, "the application ran for a request cut before its handler started")
            assertTrue(!answered.isCompleted, "a call of the cut request ended as answered")
        }
}
