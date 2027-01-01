// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.HttpClientConfig
import io.ktor.client.network.sockets.SocketTimeoutException
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.HttpTimeoutConfig
import io.ktor.client.plugins.sse.SSE
import io.ktor.client.plugins.sse.sse
import io.ktor.client.plugins.timeout
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.head
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.head
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.sse.ServerSentEvent
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import io.kuicksilver.ktor.client.h3.Stall
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import io.ktor.server.application.install as serverInstall
import io.ktor.server.sse.SSE as ServerSSE
import io.ktor.server.sse.sse as serverSse
import io.ktor.server.websocket.WebSockets as ServerWebSockets
import io.ktor.server.websocket.webSocket as serverWebSocket

/**
 * `engine { socketTimeout }`: 10 s by default, the time without progress in either direction (OkHttp's read and write
 * timeouts), over HTTP/1.1, HTTP/2 and HTTP/3; `HttpTimeout`'s value wins; WebSockets, SSE and event streams are left
 * alone. The client's time is the test's: a stall lasts because the clock is moved, not because the test waits. The servers run
 * on real time and hold what they send until the test lets it go ([Held]).
 */
private const val SLOW_STEPS = 6

class ClientSocketTimeoutTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val short = 2.seconds

    /** The places where a server, or a request's body, waits for the test: each comes with what lets it go on. */
    private class Held {
        private val places = Channel<CompletableDeferred<Unit>>(Channel.UNLIMITED)

        suspend fun here() = CompletableDeferred<Unit>().also { places.send(it) }.await()

        /** The next one that waits. */
        suspend fun next(): CompletableDeferred<Unit> = places.receive()

        /** The bytes of a request's body that the server's `/count` has read. */
        val received = MutableStateFlow(0)
    }

    /** One protocol's run: its server's [port], and where that waits. */
    private class Run(
        val scope: SteppedTestScope,
        val proto: Proto,
        val port: Int,
        val held: Held,
    ) {
        val clock get() = scope.clock
        val url = "https://127.0.0.1:$port"
    }

    /** The protocols a scenario runs over: HTTP/1.1, HTTP/2, and HTTP/3 where a QUIC server can run. */
    private enum class Proto { H1, H2, H3 }

    private fun protos(): List<Proto> = listOf(Proto.H1, Proto.H2) + if (quicServerExpected) listOf(Proto.H3) else emptyList()

    private suspend fun server(
        proto: Proto,
        routes: io.ktor.server.routing.Routing.() -> Unit,
    ) = testServer(configure = {
        http2 { enabled = proto == Proto.H2 }
        http3 { enabled = proto == Proto.H3 }
    }) {
        serverInstall(ServerSSE)
        serverInstall(ServerWebSockets)
        routing(routes)
    }

    private fun Run.client(
        socketTimeout: Duration? = short,
        block: HttpClientConfig<KuicksilverEngineConfig>.() -> Unit = {},
    ): HttpClient =
        testClient(if (proto == Proto.H3) Http3Discovery.H3Only else null, engine = {
            seamsForTest = scope.seams
            this.socketTimeout = socketTimeout
            if (proto == Proto.H1) http2 { enabled = false }
        }, block = block)

    private fun version(proto: Proto) =
        when (proto) {
            Proto.H1 -> HttpProtocolVersion.HTTP_1_1
            Proto.H2 -> HttpProtocolVersion.HTTP_2_0
            Proto.H3 -> HttpProtocolVersion.HTTP_3_0
        }

    /**
     * [e] is, or was caused by, Ktor's `SocketTimeoutException`, whose message names [millis], the timeout that fired, in
     * Ktor's form (also without `HttpTimeout`: Ktor's own message said `socket_timeout=unknown` then).
     */
    private fun assertSocketTimeout(
        e: Throwable,
        what: String,
        millis: Long = short.inWholeMilliseconds,
    ) {
        val timeout = generateSequence(e) { it.cause }.firstOrNull { it is SocketTimeoutException }
        assertNotNull(timeout, "$what: $e")
        assertContains(timeout.message.orEmpty(), "Socket timeout has expired [url=", message = what)
        assertContains(timeout.message.orEmpty(), ", socket_timeout=$millis] ms", message = what)
    }

    /**
     * [block] over each protocol, with a server and a clock of its own: a client that was closed still waits for its connections
     * to end, for [short] at most too (`H1Pool.closeAll`), and on one clock the next protocol would find that timer beside its own.
     */
    private fun each(
        protos: List<Proto> = protos(),
        block: suspend Run.() -> Unit,
    ) = protos.forEach { proto ->
        steppedTest {
            val held = Held()
            val (server, port) =
                server(proto) {
                    get("/ok") { call.respondText("ok") }
                    get("/slow") {
                        call.respondBytesWriter {
                            repeat(SLOW_STEPS) {
                                writeStringUtf8("x")
                                flush()
                                held.here()
                            }
                        }
                    }
                    head("/pause") {
                        held.here()
                        call.respondText("late")
                    }
                    get("/pause") {
                        held.here()
                        call.respondText("late")
                    }
                    get("/events") {
                        call.respondBytesWriter(contentType = ContentType.Text.EventStream) {
                            writeStringUtf8("data: a\n\n")
                            flush()
                            held.here()
                            writeStringUtf8("data: b\n\n")
                        }
                    }
                    serverSse("/sse") {
                        send(ServerSentEvent("a"))
                        held.here()
                        send(ServerSentEvent("b"))
                    }
                    serverWebSocket("/ws") {
                        val f = incoming.receive() as Frame.Text
                        held.here()
                        send(Frame.Text("late:" + f.readText()))
                    }
                    post("/sink") { held.here() }
                    post("/count") {
                        val ch = call.receiveChannel()
                        val piece = ByteArray(4096)
                        while (true) {
                            val n = ch.readAvailable(piece)
                            if (n < 0) break
                            held.received.update { it + n }
                        }
                        call.respondText("${held.received.value}")
                    }
                }
            try {
                Run(this, proto, port, held).block()
            } catch (e: AssertionError) {
                throw AssertionError("$proto: ${e.message}", e)
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    /**
     * What [call] fails with, on the engine's threads, whose reads wait on the test's clock. The clock moves once the exchange has
     * come to its [stall], and only by what a timer of [short] at most has left, until the call ends: progress seen late starts
     * the timeout over, and over HTTP/2 and HTTP/3 the time since the last progress is the connection's own, real one. The call
     * never fails before [short] passed.
     */
    private suspend fun Run.failure(
        stall: suspend () -> Unit = { held.next() },
        call: suspend () -> Unit,
    ): Throwable {
        val from = clock.time.markNow()
        val running = scope.async(scope.seams.dispatcher) { runCatching { call() } }
        stall()
        val moves = scope.launch { while (true) clock.advanceOverSeveral(clock.awaitTimerWithin(short)) }
        val e = running.await().exceptionOrNull()
        moves.cancel()
        assertNotNull(e, "$proto: the call did not fail")
        assertTrue(from.elapsedNow() >= short, "$proto: failed after ${from.elapsedNow()}: $e")
        return e
    }

    /** [failure] of a response body of [path] that stalls after its first piece, which the application has read by then. */
    private suspend fun Run.bodyFailure(
        c: HttpClient,
        path: String,
    ): Throwable {
        val got = MutableStateFlow("")
        return failure({ got.first { it.isNotEmpty() } }) { read(c, path, got) }
    }

    /** The response of [path] with its body piece by piece in [got]. */
    private suspend fun Run.read(
        c: HttpClient,
        path: String,
        got: MutableStateFlow<String>,
    ): HttpProtocolVersion =
        c.prepareGet("$url$path").execute { r ->
            val body = r.bodyAsChannel()
            val piece = ByteArray(64)
            while (true) {
                val n = body.readAvailable(piece, 0, piece.size)
                if (n < 0) break
                got.value += piece.decodeToString(0, n)
            }
            r.version
        }

    /**
     * [call], whose server waits once: twice the timeout passes before that goes on, and it ends as if nothing had been. An
     * ordinary request of the same client there and back before the clock moves, and after, gives the call the time to come to
     * its wait, and to notice what passed. Where the timeout rules the wait for the response's head and not the rest, that is
     * no proof that the head was read (a slow device): [call] completes [atRest] then, and the clock waits for it.
     */
    private suspend fun <T> Run.unhurried(
        c: HttpClient,
        atRest: CompletableDeferred<Unit>? = null,
        call: suspend () -> T,
    ): T {
        val running = scope.async(scope.seams.dispatcher) { call() }
        running.invokeOnCompletion { e -> if (e != null) atRest?.completeExceptionally(e) }
        val place = held.next()
        atRest?.await()

        suspend fun another() = assertEquals("ok", withContext(scope.seams.dispatcher) { c.get("$url/ok").bodyAsText() })
        another()
        clock.advanceOverSeveral(short * 2)
        another()
        place.complete(Unit)
        // the end of a WebSocket over HTTP/1.1 asks the kernel every few milliseconds whether it took the last bytes
        return scope.pollsPass { running.await() }
    }

    @Test fun theDefaultIsTenSeconds() {
        assertEquals(10.seconds, KuicksilverEngineConfig().socketTimeout)
    }

    @Test fun negative_aTimeoutBelowOneMillisecondIsRefused() {
        for (bad in listOf(Duration.ZERO, (-1).seconds, 500.nanoseconds)) {
            val e = assertFailsWith<IllegalArgumentException>("$bad") { HttpClient(Kuicksilver) { engine { socketTimeout = bad } }.close() }
            assertContains(e.message!!, "socketTimeout must be at least 1 ms or null")
        }
        HttpClient(Kuicksilver) { engine { socketTimeout = null } }.close()
    }

    /**
     * Ktor's request timeout ends a HEAD whose server never answers. The answer never comes while the test waits: a call that
     * would only end with it hangs.
     */
    @Test fun negative_aRequestTimeoutEndsAHeadThatGetsNoAnswer() =
        each {
            client(socketTimeout = null, block = { install(HttpTimeout) { requestTimeoutMillis = short.inWholeMilliseconds } }).use { c ->
                val e = failure { c.head("$url/pause") }
                assertIs<HttpRequestTimeoutException>(e, "$proto")
            }
        }

    /** A server that accepts and stays silent no longer holds a call forever: the default fails it, no `HttpTimeout` needed. */
    @Test fun negative_aSilentServerTimesOutBeforeTheHead() =
        each {
            client().use { c -> assertSocketTimeout(failure { c.get("$url/pause") }, "$proto") }
        }

    @Test fun negative_aStalledResponseBodyTimesOut() =
        each {
            client().use { c -> assertSocketTimeout(bodyFailure(c, "/slow"), "$proto") }
        }

    /** 256 MiB: more than any buffer on the way. */
    private fun endlessBody() =
        object : OutgoingContent.WriteChannelContent() {
            override suspend fun writeTo(channel: ByteWriteChannel) {
                val chunk = ByteArray(64 * 1024)
                repeat(4096) { channel.writeFully(chunk) }
            }
        }

    /** A peer that stops reading stalls the upload (flow control, full socket buffers): the write side times out too. */
    @Test fun negative_aStalledUploadTimesOut() =
        each {
            client().use { c -> assertSocketTimeout(failure { c.post("$url/sink") { setBody(endlessBody()) } }, "$proto") }
        }

    /**
     * What a server sends that takes nothing of a stalled upload is no progress: over HTTP/2 a PING, and window for the connection
     * while the request's stream has none. Both come twice within each timeout, and the call fails all the same.
     */
    @Test fun negative_whatElseTheServerSendsKeepsNoStalledUpload() =
        steppedTest {
            val stalled = Job()
            val nudges = Channel<Unit>(Channel.UNLIMITED)
            val answers = Channel<Unit>(Channel.UNLIMITED)
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, output ->
                input.readByteArray(24) // the client's preface
                output.writeFully(h2Frame(H2_SETTINGS))
                output.flush()
                val nudging =
                    launch {
                        for (n in nudges) {
                            output.writeFully(h2Frame(H2_WINDOW_UPDATE, payload = byteArrayOf(0, 0, 0x40, 0)))
                            output.writeFully(h2Frame(H2_PING, payload = ByteArray(8)))
                            output.flush()
                        }
                    }
                var taken = 0
                try {
                    while (true) {
                        val head = input.readByteArray(9)
                        val length = head.take(3).fold(0) { a, b -> (a shl 8) or (b.toInt() and 0xff) }
                        input.discard(length.toLong())
                        if (head[3] == H2_PING) answers.send(Unit)
                        if (head[3] == H2_DATA) taken += length
                        if (taken == H2_DEFAULT_WINDOW) stalled.complete()
                    }
                } catch (_: kotlinx.io.EOFException) {
                    // the client is closed
                } finally {
                    nudging.cancel()
                }
            }) { port ->
                testClient(engine = {
                    seamsForTest = seams
                    socketTimeout = short
                }).use { c ->
                    val call = async(seams.dispatcher) { runCatching { c.post("https://127.0.0.1:$port/") { setBody(endlessBody()) } } }
                    stalled.join()
                    var silent = Duration.ZERO
                    while (true) {
                        // the timer the call waits on next, if it still does
                        val next = async { clock.awaitTimerWithin(short) }
                        select {
                            call.onJoin { next.cancel() }
                            next.onJoin {}
                        }
                        if (call.isCompleted) break
                        // the last of the body may be seen to leave only once the clock moved, which starts the timeout over
                        assertTrue(silent < short * 4, "the call still waits after $silent of a stalled upload")
                        val step = minOf(next.await(), short / 2)
                        clock.advanceOverSeveral(step)
                        silent += step
                        nudges.send(Unit)
                        answers.receive()
                    }
                    assertSocketTimeout(assertNotNull(call.await().exceptionOrNull()), "HTTP/2")
                    assertTrue(silent >= short, "failed after $silent")
                }
            }
        }

    /** One HTTP/2 frame of the connection's (stream 0). */
    private fun h2Frame(
        type: Byte,
        payload: ByteArray = ByteArray(0),
    ): ByteArray = byteArrayOf(0, 0, payload.size.toByte(), type, 0, 0, 0, 0, 0) + payload

    /**
     * HTTP/1.1, the order a loaded host can take: the expiry closes the connection under the stalled body, whose write then
     * fails with "connection closed"; that failure may be recorded before the exchange looks at it
     * ([io.kuicksilver.ktor.client.h1.H1Pool.exchangeFailedForTest] waits for the body's end there). The call still fails
     * with the socket timeout, not with the closed channel the timeout caused.
     */
    @Test fun negative_aStalledUploadTimesOutWhenItsBodyFailsFirst() =
        each(listOf(Proto.H1)) {
            client().use { c ->
                val bodyFailure = CompletableDeferred<Throwable?>()
                (c.engine as KuicksilverEngine).h1.exchangeFailedForTest = { sender ->
                    if (sender != null) {
                        sender.sent.await()
                        bodyFailure.complete(sender.failure)
                    }
                }
                val e = failure { c.post("$url/sink") { setBody(endlessBody()) } }
                assertTrue(bodyFailure.isCompleted, "the exchange looked at its body: $e")
                assertNotNull(bodyFailure.await(), "the body's write failed before the exchange looked: $e")
                assertSocketTimeout(e, "$proto (the body failed with ${bodyFailure.await()})")
            }
        }

    /**
     * The timeout is inactivity: a download that keeps moving never trips it, though it takes several times as long. Each
     * piece starts the timeout over: the reader waits with all of it before the next three quarters pass.
     */
    @Test fun aSlowButProgressingDownloadNeverTimesOut() =
        each {
            client().use { c ->
                val got = MutableStateFlow("")
                val call = scope.async(scope.seams.dispatcher) { read(c, "/slow", got) }
                repeat(SLOW_STEPS) { i ->
                    val place = held.next()
                    got.first { it.length > i }
                    clock.awaitTimer(short)
                    clock.advanceOverSeveral(short * 3 / 4)
                    place.complete(Unit)
                }
                assertEquals(version(proto), call.await())
                assertEquals("x".repeat(SLOW_STEPS), got.value)
            }
        }

    /**
     * The same for a request's body. The next piece goes only once the server has read the last one: over HTTP/2 one that comes
     * while the connection's writer still has the last one waits for it, rightly, with a timer of its own (`H2Runtime.awaitPeer`)
     * beside the exchange's, which is the one meant here. So one timer is all there may be at each step.
     */
    @Test fun aSlowButProgressingUploadNeverTimesOut() =
        each {
            client().use { c ->
                val call =
                    scope.async(scope.seams.dispatcher) {
                        val r =
                            c.post("$url/count") {
                                setBody(
                                    object : OutgoingContent.WriteChannelContent() {
                                        override suspend fun writeTo(channel: ByteWriteChannel) {
                                            repeat(SLOW_STEPS) {
                                                channel.writeFully(ByteArray(1024))
                                                channel.flush()
                                                held.here()
                                            }
                                        }
                                    },
                                )
                            }
                        r.bodyAsText()
                    }
                repeat(SLOW_STEPS) { i ->
                    val place = held.next()
                    held.received.first { it == (i + 1) * 1024 }
                    clock.awaitTimer(short)
                    clock.advanceOverSeveral(short * 3 / 4)
                    place.complete(Unit)
                }
                assertEquals("${SLOW_STEPS * 1024}", call.await(), "$proto")
            }
        }

    /** SSE (the plugin's sessions, and any `text/event-stream` body) is long-lived by nature: the default leaves it alone. */
    @Test fun eventStreamsAreLeftAlone() =
        each {
            client(block = { install(SSE) }).use { c ->
                // Ktor's SSE plugin over HTTP/2 and HTTP/3 gets no events from this engine whatever the timeout (a separate
                // bug, not the socket timeout's, which an SSE request never takes); the plain event stream below covers them
                if (proto == Proto.H1) {
                    val got = ArrayList<String>()
                    unhurried(c) { c.sse("$url/sse") { incoming.collect { e -> e.data?.let { got += it } } } }
                    assertEquals(listOf("a", "b"), got, "$proto")
                }
                val head = CompletableDeferred<Unit>()
                val asked =
                    unhurried(c, atRest = head) {
                        c.prepareGet("$url/events") { header(HttpHeaders.Accept, "text/event-stream") }.execute { r ->
                            head.complete(Unit)
                            r.bodyAsText()
                        }
                    }
                assertEquals("data: a\n\ndata: b\n\n", asked, "$proto")
            }
        }

    /**
     * L1: a server cannot turn the client's timeout off by answering an ordinary request with `text/event-stream`: only a
     * request that asked for an event stream is left alone.
     */
    @Test fun negative_anEventStreamNobodyAskedForKeepsTheTimeout() =
        each {
            client().use { c -> assertSocketTimeout(bodyFailure(c, "/events"), "$proto") }
        }

    /** An explicit `HttpTimeout` still applies to them: the application asked for it. */
    @Test fun negative_anExplicitHttpTimeoutStillAppliesToEventStreams() =
        each {
            client(socketTimeout = null, block = {
                install(HttpTimeout) { socketTimeoutMillis = short.inWholeMilliseconds }
            }).use { c -> assertSocketTimeout(bodyFailure(c, "/events"), "$proto") }
        }

    private suspend fun Run.quietWebSocket(c: HttpClient) {
        // over HTTP/2 a WebSocket goes on a connection that is there already, else on one of its own over HTTP/1.1
        assertEquals("ok", withContext(scope.seams.dispatcher) { c.get("$url/ok").bodyAsText() })
        var over: HttpProtocolVersion? = null
        val answer =
            unhurried(c) {
                var answer = ""
                c.webSocket("wss://127.0.0.1:$port/ws") {
                    over = call.response.version
                    send(Frame.Text("hi"))
                    answer = (incoming.receive() as Frame.Text).readText()
                }
                answer
            }
        assertEquals("late:hi", answer, "$proto")
        assertEquals(version(proto), over)
    }

    /** A WebSocket session that is quiet for longer than the timeout is not cut (its pings are the session's own watch). */
    @Test fun webSocketSessionsAreLeftAlone() = each { client(block = { install(WebSockets) }).use { c -> quietWebSocket(c) } }

    /**
     * Ktor's client-wide `HttpTimeout` copies its socket timeout to every request, WebSocket ones included (it leaves only
     * its request timeout off them), as a per-request value would be; on a WebSocket that bounds the opening handshake, and
     * over HTTP/2 a frame's wait for the stream's window, never a quiet session (its pings watch it).
     */
    @Test fun aClientWideHttpTimeoutLeavesQuietWebSocketSessionsAlone() =
        each {
            client(socketTimeout = null, block = {
                install(WebSockets)
                install(HttpTimeout) { socketTimeoutMillis = short.inWholeMilliseconds }
            }).use { c -> quietWebSocket(c) }
        }

    /**
     * An SSE session of Ktor's `SSE` plugin does take a client-wide `HttpTimeout` socket timeout (Ktor copies it to the
     * request, and an explicit value applies to event streams): the guides say so, and how to turn it off for the session.
     */
    @Test fun negative_aClientWideHttpTimeoutReachesSseSessions() =
        // Ktor's SSE plugin over HTTP/2 and HTTP/3 gets no events from this engine (eventStreamsAreLeftAlone)
        each(listOf(Proto.H1)) {
            client(socketTimeout = null, block = {
                install(SSE)
                install(HttpTimeout) { socketTimeoutMillis = short.inWholeMilliseconds }
            }).use { c ->
                assertSocketTimeout(failure { c.sse("$url/sse") { incoming.collect { } } }, "$proto")
                val got = ArrayList<String>()
                unhurried(c) {
                    c.sse("$url/sse", request = {
                        timeout { socketTimeoutMillis = HttpTimeoutConfig.INFINITE_TIMEOUT_MS }
                    }) { incoming.collect { ev -> ev.data?.let { got += it } } }
                }
                assertEquals(listOf("a", "b"), got, "$proto: off for the session")
            }
        }

    /** `HttpTimeout` wins in both directions: a longer value, `INFINITE_TIMEOUT_MS` per request, and a shorter one. */
    @Test fun httpTimeoutTakesPrecedence() =
        each {
            client(block = { install(HttpTimeout) { socketTimeoutMillis = 10_000 } }).use { c ->
                assertEquals("late", unhurried(c) { c.get("$url/pause").bodyAsText() }, "$proto: HttpTimeout's 10 s")
            }
            client().use { c ->
                assertSocketTimeout(failure { c.get("$url/pause") }, "$proto: the default")
                val r =
                    unhurried(c) {
                        c.get("$url/pause") { timeout { socketTimeoutMillis = HttpTimeoutConfig.INFINITE_TIMEOUT_MS } }.bodyAsText()
                    }
                assertEquals("late", r, "$proto: off for one request")
            }
            client(socketTimeout = 10.seconds, block = {
                install(HttpTimeout) { socketTimeoutMillis = short.inWholeMilliseconds }
            }).use { c -> assertSocketTimeout(failure { c.get("$url/pause") }, "$proto: HttpTimeout's shorter") }
        }

    /** `null` is off (ADR-0026 principle 6). */
    @Test fun nullTurnsItOff() =
        each {
            client(socketTimeout = null).use { c ->
                assertEquals("late", unhurried(c) { c.get("$url/pause").bodyAsText() }, "$proto")
            }
        }

    /** What the engine applies to which request, without a connection. */
    @Test fun whichRequestsTakeTheDefault() {
        val config = KuicksilverEngineConfig()

        fun request(block: HttpRequestBuilder.() -> Unit = {}) =
            HttpRequestBuilder()
                .apply {
                    url("https://a.test/")
                    block()
                }.build()
        assertEquals(10_000L, request().socketTimeoutMillis(config))
        assertNull(request { setCapability(io.ktor.client.plugins.sse.SSECapability, Unit) }.socketTimeoutMillis(config))
        val accepts = request { header(HttpHeaders.Accept, "application/json, text/event-stream;q=0.9") }
        assertNull(accepts.bodySocketTimeoutMillis(config, "text/event-stream; charset=utf-8"))
        assertNull(accepts.bodySocketTimeoutMillis(config, "Text/Event-Stream"))
        assertNull(
            request { setCapability(io.ktor.client.plugins.sse.SSECapability, Unit) }.bodySocketTimeoutMillis(config, "text/event-stream"),
        )
        // not asked for: the server's choice of type changes nothing (L1)
        assertEquals(10_000L, request().bodySocketTimeoutMillis(config, "text/event-stream"))
        assertEquals(10_000L, request().bodySocketTimeoutMillis(config, "text/plain"))
        assertEquals(10_000L, request().bodySocketTimeoutMillis(config, null))
        assertEquals(
            300L,
            request {
                header(HttpHeaders.Accept, "text/event-stream")
                setCapability(io.ktor.client.plugins.HttpTimeoutCapability, HttpTimeoutConfig(socketTimeoutMillis = 300))
            }.bodySocketTimeoutMillis(config, "text/event-stream"),
        )
        assertNull(
            request {
                setCapability(
                    io.ktor.client.plugins.HttpTimeoutCapability,
                    HttpTimeoutConfig(socketTimeoutMillis = HttpTimeoutConfig.INFINITE_TIMEOUT_MS),
                )
            }.socketTimeoutMillis(config),
        )
        // HttpTimeout installed without a socket timeout (only a request timeout): the engine's default applies
        assertEquals(
            10_000L,
            request {
                setCapability(io.ktor.client.plugins.HttpTimeoutCapability, HttpTimeoutConfig(requestTimeoutMillis = 30_000))
            }.socketTimeoutMillis(config),
        )
        assertNull(request().socketTimeoutMillis(KuicksilverEngineConfig().apply { socketTimeout = null }))
    }

    /**
     * The wiring of the cause: a socket timeout that runs out as a stall is declared names it (the end-to-end behaviour, the
     * timer standing still during a stall, is ClientH3StallTest's aStallHoldsTheSocketTimeoutUntilThePathComesBack and
     * negative_aStallThatLastsFailsAtAbandonAfterNotAtTheSocketTimeout).
     */
    @Test fun aTimeoutDuringAStallCarriesTheStall(): Unit =
        virtualTest {
            val request = HttpRequestBuilder().apply { url("https://a.test/") }.build()
            val stall = Stall(2.seconds, 3, handshakeComplete = true)
            val e =
                assertFailsWith<SocketTimeoutException> {
                    withSocketInactivityTimeout(request, 50, Activity(), cause = { stall.exception(it) }) { awaitCancellation() }
                }
            assertIs<QuicStalledException>(e.cause)
            val plain =
                assertFailsWith<SocketTimeoutException> { withSocketInactivityTimeout(request, 50, Activity()) { awaitCancellation() } }
            assertIs<kotlinx.coroutines.CancellationException>(plain.cause)
            assertEquals("Socket timeout has expired [url=https://a.test/, socket_timeout=50] ms", plain.message)
        }

    /** A body read that waits longer than the socket timeout names it too, with and without a stall's hold. */
    @Test fun negative_aStalledBodyReadNamesItsTimeout(): Unit =
        virtualTest {
            val request = HttpRequestBuilder().apply { url("https://a.test/") }.build()
            for (hold in listOf(null, kotlinx.coroutines.flow.MutableStateFlow(false))) {
                val body =
                    SocketTimeoutChannel(
                        io.ktor.utils.io
                            .ByteChannel(),
                        50,
                        request,
                        hold = hold,
                    )
                val e = assertFailsWith<SocketTimeoutException>("hold $hold") { body.awaitContent(1) }
                assertEquals("Socket timeout has expired [url=https://a.test/, socket_timeout=50] ms", e.message, "hold $hold")
            }
        }
}

// HTTP/2's frame types (RFC 9113 section 6) and the window a stream and a connection start with (section 6.9.2)
private const val H2_DATA: Byte = 0
private const val H2_SETTINGS: Byte = 4
private const val H2_PING: Byte = 6
private const val H2_WINDOW_UPDATE: Byte = 8
private const val H2_DEFAULT_WINDOW = 65_535
