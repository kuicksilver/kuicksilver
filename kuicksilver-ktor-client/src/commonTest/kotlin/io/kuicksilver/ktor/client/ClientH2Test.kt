// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.http2Settings
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.readByteArray
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** The call's failure when a new HTTP/2 connection takes no request (H1Pool). */
private const val REFUSAL = "the server took no request on a new HTTP/2 connection (GOAWAY or SETTINGS_MAX_CONCURRENT_STREAMS 0)"

/**
 * HTTP/2 on the TCP path (RFC 9113; docs/guide/client.md, "HTTP/2 on the client"): ALPN `h2`, one multiplexed connection per route, the
 * protocol race's TCP side, repeats of requests the server did not process, HTTP_1_1_REQUIRED, deadlines. The server is
 * our HTTP/2 runtime over a TLS listener on loopback (tlsH2WithSilentUdp), answering as each test needs.
 */
@OptIn(ExperimentalAtomicApi::class)
class ClientH2Test {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun ok(
        r: io.kuicksilver.http2.runtime.H2ServerStream,
        text: String = "h2",
    ) {
        r.respond(200, listOf("content-type" to "text/plain"))
        r.sendBody(ByteReadChannel(text.encodeToByteArray()))
    }

    private fun engine(c: io.ktor.client.HttpClient) = c.engine as KuicksilverEngine

    @Test fun negotiatesH2AndMultiplexes() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r, r.path) }) { port, log ->
                testClient().use { c ->
                    val responses = coroutineScope { (1..50).map { i -> async { c.get("https://127.0.0.1:$port/$i") } }.awaitAll() }
                    for ((i, r) in responses.withIndex()) {
                        assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                        assertEquals("/${i + 1}", r.bodyAsText())
                        assertEquals(HttpProtocolVersion.HTTP_2_0, r.kuicksilverDiagnostics!!.protocol)
                    }
                    // ten requests went out before the first connection existed; those that opened a TCP connection of their
                    // own closed it and used the first (or a second, when the first was full): at most one stays
                    assertEquals(1, engine(c).h1.h2.connectionCount)
                    val accepted = log.acceptCount
                    repeat(accepted - 1) { withTimeout(10.seconds) { log.ended.receive() } }
                    assertTrue(log.protocols.all { it == "h2" })
                }
            }
        }

    /**
     * RFC 9113 section 9.1: clients SHOULD NOT open more than one HTTP/2 connection to an origin. Ten requests that start
     * together toward a new origin open one TLS connection: while one connect is in flight the others wait for it (Go's
     * dialCall), and use it once it turned out to be HTTP/2.
     */
    @Test fun concurrentFirstRequestsOpenOneConnection() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, log ->
                testClient().use { c ->
                    val all = coroutineScope { (1..10).map { async { c.get("https://127.0.0.1:$port/").bodyAsText() } }.awaitAll() }
                    assertEquals(List(10) { "h2" }, all)
                    assertEquals(1, log.acceptCount)
                }
            }
        }

    /**
     * The gap between "no HTTP/2 connection to reuse" and "may I dial": a connection that another request registered in
     * that gap must be used, not a second one dialled. The hook holds the second request there until the first call is
     * done (its connection is in the pool by then).
     */
    @Test fun aConnectionRegisteredWhileWaitingForAPermitIsUsed() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, log ->
                testClient().use { c ->
                    val firstDone = CompletableDeferred<Unit>()
                    val arrivals = AtomicInt(0)
                    engine(c).h1.beforeDialForTest = { if (arrivals.addAndFetch(1) > 1) firstDone.await() }
                    coroutineScope {
                        val a = async { c.get("https://127.0.0.1:$port/").bodyAsText().also { firstDone.complete(Unit) } }
                        val b = async { c.get("https://127.0.0.1:$port/").bodyAsText().also { firstDone.complete(Unit) } }
                        assertEquals(listOf("h2", "h2"), listOf(a.await(), b.await()))
                    }
                    assertEquals(1, log.acceptCount)
                }
            }
        }

    /** The wait is for HTTP/2 only: once the first connect turned out HTTP/1.1, the others connect in parallel as before. */
    @Test fun concurrentFirstRequestsToAnH1ServerStillComplete() =
        clientTest {
            tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, output ->
                while (true) {
                    if (readRequest(input).isEmpty()) break
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                }
            }) { port ->
                testClient().use { c ->
                    val all = coroutineScope { (1..10).map { async { c.get("https://127.0.0.1:$port/").bodyAsText() } }.awaitAll() }
                    assertEquals(List(10) { "h1" }, all)
                }
            }
        }

    @Test fun sequentialRequestsReuseOneConnection() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, log ->
                val listener = EventRecorder()
                testClient(engine = { observability { eventListener = listener } }).use { c ->
                    repeat(3) { assertEquals("h2", c.get("https://127.0.0.1:$port/").bodyAsText()) }
                    assertEquals(1, log.acceptCount)
                    assertEquals(listOf(false, true, true), listener.acquired.map { it.second })
                    assertTrue(listener.acquired.all { it.first == HttpProtocolVersion.HTTP_2_0 })
                    // protocolSelected follows the connection and names its real protocol, before connectionAcquired
                    assertEquals(HttpProtocolVersion.HTTP_2_0, listener.selected.first())
                    assertTrue(listener.order.indexOf("protocolSelected") < listener.order.indexOf("connectionAcquired"))
                }
            }
        }

    @Test fun serverWithoutH2StaysOnH1() =
        clientTest {
            tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, output ->
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nh1")
                runCatching { input.readBuffer() } // the client closes first: closing here could cut the response short
            }) { port ->
                testClient().use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("h1", r.bodyAsText())
                }
            }
        }

    /** `http2 { enabled = false }` offers only `http/1.1`: a server that prefers h2 picks HTTP/1.1, as in 0.2. */
    @Test fun disabledOffersOnlyHttp11() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }, h1 = { _, input, output ->
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nh1")
                runCatching { input.readBuffer() } // the client closes first: closing here could cut the response short
            }) { port, log ->
                testClient(engine = { http2 { enabled = false } }).use { c ->
                    assertEquals(HttpProtocolVersion.HTTP_1_1, c.get("https://127.0.0.1:$port/").version)
                    assertEquals(listOf<String?>("http/1.1"), log.protocols)
                }
            }
        }

    /**
     * The default client, which allows TLS 1.2 (0.3.0), offers h2 too (RFC 9113 section 9.2): a TLS 1.2 renegotiation, which
     * section 9.2.1 makes a connection error, is reported by the TLS layer and fails the connection with PROTOCOL_ERROR
     * (H2InteropTest, against a TLS 1.2 server). Here the server has TLS 1.3 and picks h2.
     */
    @Test fun tls12AllowedStillOffersH2() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, log ->
                testClient().use { c ->
                    assertEquals(HttpProtocolVersion.HTTP_2_0, c.get("https://127.0.0.1:$port/").version)
                    assertEquals(listOf<String?>("h2"), log.protocols)
                }
            }
        }

    /** An invalid status code (RFC 9110 section 15) is a 500 described by the digits the server sent, as over HTTP/1.1. */
    @Test fun aResponseWithAnInvalidStatusCodeIsA500() =
        clientTest {
            // HPACK: a literal without indexing, its name `:status` (static index 8), its value "600"
            val head = byteArrayOf(0x08, 0x03) + "600".encodeToByteArray()
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, output ->
                rawH2Server(input, output, answerHead = head)
            }) { port ->
                testClient(engine = { connectTimeout = 2.seconds }).use { c ->
                    val status = c.get("https://127.0.0.1:$port/").status
                    assertEquals(500 to "600", status.value to status.description)
                }
            }
        }

    /**
     * A connection reused after a quiet spell is checked first (Chromium's PING on a session "at risk of loss"): a PING
     * that is not answered within its bound retires the connection, and the request, which never went out on it, takes a
     * new connection instead of hanging on a dead one.
     */
    @Test fun negative_silentIdleConnectionIsRetiredByAHealthPing() =
        clientTest {
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { index, _, input, output ->
                rawH2Server(input, output, answerOnce = index == 0)
            }) { port ->
                testClient(engine = { connectTimeout = 2.seconds }).use { c ->
                    val e = engine(c)
                    e.h1.h2HealthAfterIdleMillis = 0 // every reuse is checked
                    assertEquals(200, c.get("https://127.0.0.1:$port/").status.value)
                    // connection 0 now answers nothing: the health PING fails, connection 1 serves the request
                    assertEquals(200, c.get("https://127.0.0.1:$port/").status.value)
                }
            }
        }

    /**
     * The same after a sleep, by the pool's own clock: the 10 s of quiet passed on it, though no timer of the connection saw
     * them. Without a quiet spell the reuse is not checked.
     */
    @Test fun negative_aConnectionQuietThroughASleepIsCheckedBeforeItsNextRequest() =
        clientTest {
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { index, _, input, output ->
                rawH2Server(input, output, answerOnce = index == 0)
            }) { port ->
                testClient(engine = { connectTimeout = 2.seconds }).use { c ->
                    val e = engine(c)
                    val checks = AtomicInt(0)
                    e.h1.healthCheckForTest = { checks.incrementAndFetch() }
                    assertEquals(200, c.get("https://127.0.0.1:$port/").status.value)
                    e.h1.ageClock.aheadForTest = 15_000
                    // connection 0 now answers nothing, neither the PING nor a request: connection 1 serves this one
                    assertEquals(200, withTimeout(30.seconds) { c.get("https://127.0.0.1:$port/") }.status.value)
                    assertEquals(1, checks.load())
                    assertEquals(200, c.get("https://127.0.0.1:$port/").status.value, "at once on connection 1")
                    assertEquals(1, checks.load())
                }
            }
        }

    /**
     * A failed health PING on a connection that still carries a call (a long poll) does not cut that call: the connection
     * gets GOAWAY (no new streams) and the new request goes to a new connection, while the running stream finishes.
     */
    @Test fun failedHealthPingSparesStreamsInFlight() =
        clientTest {
            val finishFirst = CompletableDeferred<Unit>()
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { index, _, input, output ->
                rawH2Server(input, output, answerOnce = index == 0, finishFirst = finishFirst.takeIf { index == 0 })
            }) { port ->
                testClient(engine = { connectTimeout = 2.seconds }).use { c ->
                    engine(c).h1.h2HealthAfterIdleMillis = 0
                    c.prepareGet("https://127.0.0.1:$port/poll").execute { poll ->
                        assertEquals(200, poll.status.value)
                        // connection 0 answers no PING now: the next request goes elsewhere...
                        assertEquals(200, c.get("https://127.0.0.1:$port/").status.value)
                        // ...and the long poll on connection 0 still ends normally
                        finishFirst.complete(Unit)
                        assertEquals("done", poll.bodyAsText())
                    }
                }
            }
        }

    /**
     * A burst of requests onto a connection that is due for a health check shares one PING: forty checks of their own
     * overflowed the core's sixteen outstanding PINGs, the dropped ones never got an answer, and a healthy connection was
     * aborted under the burst.
     */
    @Test fun healthCheckBurstSharesOnePing() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, log ->
                testClient(engine = { connectTimeout = 3.seconds }).use { c ->
                    engine(c).h1.h2HealthAfterIdleMillis = 0 // every reuse is checked
                    assertEquals("h2", c.get("https://127.0.0.1:$port/").bodyAsText())
                    val all = coroutineScope { (1..40).map { async { c.get("https://127.0.0.1:$port/").bodyAsText() } }.awaitAll() }
                    assertEquals(List(40) { "h2" }, all)
                    assertEquals(1, log.acceptCount, "the healthy connection served the burst")
                }
            }
        }

    /**
     * A request cancelled during the health check of the HTTP/2 connection it reserved a stream on (the race's TCP side when
     * HTTP/3 wins, or its connect timeout) gives the stream back: a reservation kept for good holds a concurrent-stream slot
     * and keeps the connection from ever being idle, so the pool never evicts it (it retires only connections without
     * reserved streams).
     */
    @Test fun negative_aRequestCancelledDuringTheHealthCheckGivesItsStreamBack() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, _ ->
                testClient().use { c ->
                    val e = engine(c)
                    assertEquals(HttpProtocolVersion.HTTP_2_0, c.get("https://127.0.0.1:$port/").version)
                    assertEquals(0, e.h1.h2.streamCount)
                    e.h1.h2HealthAfterIdleMillis = 0 // the next reuse is checked
                    // the engine's coroutine of the call, in its health check: cancelling the caller reaches it through
                    // Ktor's call job, so the test waits for that coroutine's end, not only the caller's
                    val checking = CompletableDeferred<kotlinx.coroutines.Job>()
                    e.h1.healthCheckForTest = {
                        checking.complete(kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]!!)
                        kotlinx.coroutines.awaitCancellation() // the health check outlasts its caller
                    }
                    try {
                        coroutineScope {
                            val caller = launch { c.get("https://127.0.0.1:$port/") }
                            val call = checking.await()
                            assertEquals(1, e.h1.h2.streamCount, "the request reserved its stream before the check")
                            caller.cancel()
                            call.join()
                            caller.join()
                        }
                    } finally {
                        e.h1.healthCheckForTest = null
                    }
                    assertEquals(0, e.h1.h2.streamCount, "the cancelled request's stream is given back")
                    assertEquals(1, e.h1.h2.connectionCount, "the connection stays, idle and so evictable")
                    e.h1.h2HealthAfterIdleMillis = Long.MAX_VALUE
                    assertEquals("h2", c.get("https://127.0.0.1:$port/").bodyAsText())
                }
            }
        }

    /** The kill switch for HTTP/3 does not turn HTTP/2 off. */
    @Test fun http3SwitchedOffStillUsesH2() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, _ ->
                testClient(Http3Discovery.Preferred, engine = { http3 { allowed = { false } } }).use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals(FallbackReason.Http3Disabled, r.kuicksilverDiagnostics!!.fallback)
                }
            }
        }

    @Test fun raceTcpSideIsH2() =
        clientTest {
            tlsH2WithSilentUdp(silentUdp = true, onRequest = { _, r -> ok(r) }) { port, _ ->
                val listener = EventRecorder()
                testClient(Http3Discovery.Preferred, engine = {
                    observability { eventListener = listener }
                    http3 { expert { raceHeadStart = RaceHeadStart.Fixed(10.milliseconds) } }
                })
                    .use { c ->
                        val r = c.get("https://127.0.0.1:$port/")
                        assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                        assertEquals(listOf(HttpProtocolVersion.HTTP_2_0), listener.raceWinners)
                        val d = r.kuicksilverDiagnostics!!
                        assertEquals(HttpProtocolVersion.HTTP_2_0, d.protocol)
                        assertEquals(FallbackReason.H3NotReady, d.fallback)
                        assertTrue(d.raced)
                    }
            }
        }

    @Test fun secondConnectionAtMaxConcurrentStreams() =
        clientTest {
            val arrived = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val gate = CompletableDeferred<Unit>()
            tlsH2WithSilentUdp(
                settings =
                    http2Settings {
                        maxConcurrentStreams = 2
                    },
                onRequest = { _, r ->
                    arrived.send(Unit)
                    gate.await()
                    ok(r)
                },
            ) { port, log ->
                testClient().use { c ->
                    coroutineScope {
                        val calls = (1..5).map { async { c.get("https://127.0.0.1:$port/").bodyAsText() } }
                        repeat(5) { withTimeout(10.seconds) { arrived.receive() } }
                        // two streams each: three connections for five requests, never more
                        assertEquals(3, engine(c).h1.h2.connectionCount)
                        assertTrue(log.acceptCount <= 5)
                        gate.complete(Unit)
                        assertEquals(List(5) { "h2" }, calls.awaitAll())
                    }
                }
            }
        }

    @Test fun waitsForAFreeStreamAtTheRouteLimit() =
        clientTest {
            val arrived = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val gate = CompletableDeferred<Unit>()
            tlsH2WithSilentUdp(
                settings =
                    http2Settings {
                        maxConcurrentStreams = 1
                    },
                onRequest = { _, r ->
                    arrived.send(Unit)
                    gate.await()
                    ok(r)
                },
            ) { port, log ->
                testClient(engine = { pool { maxConnectionsPerRoute = 1 } }).use { c ->
                    coroutineScope {
                        val first = async { c.get("https://127.0.0.1:$port/").bodyAsText() }
                        withTimeout(10.seconds) { arrived.receive() }
                        // the only connection is full and the route has no room for another: the second waits for the stream
                        val pool = engine(c).h1.pool
                        val before = pool.queuedForTest.value
                        val second = async { c.get("https://127.0.0.1:$port/").bodyAsText() }
                        withTimeout(10.seconds) { pool.queuedForTest.first { it > before } }
                        gate.complete(Unit)
                        assertEquals("h2", first.await())
                        assertEquals("h2", second.await())
                        assertEquals(1, log.acceptCount)
                    }
                }
            }
        }

    @Test fun refusedStreamRetried() =
        clientTest {
            val n = AtomicInt(0)
            tlsH2WithSilentUdp(onRequest = { _, r ->
                if (n.addAndFetch(1) == 1) r.reset(Http2ErrorCode.REFUSED_STREAM) else ok(r)
            }) { port, _ ->
                val listener = EventRecorder()
                testClient(engine = { observability { eventListener = listener } }).use { c ->
                    val r = c.post("https://127.0.0.1:$port/") { setBody("payload") }
                    assertEquals("h2", r.bodyAsText())
                    // RFC 9113 section 8.7: REFUSED_STREAM means nothing was processed, so even a POST goes again
                    assertEquals(2, r.kuicksilverDiagnostics!!.attempts)
                    assertEquals(1, listener.retries.size)
                }
            }
        }

    /** A 4 MiB body from a writer: far more than a channel buffers, so a writer nobody reads from suspends. */
    private class WriterBody(
        val firstEnded: CompletableDeferred<Unit> = CompletableDeferred(),
    ) : io.ktor.http.content.OutgoingContent.WriteChannelContent() {
        val started = AtomicInt(0)

        override val contentLength: Long = SIZE.toLong()

        override suspend fun writeTo(channel: io.ktor.utils.io.ByteWriteChannel) {
            val attempt = started.addAndFetch(1)
            try {
                val chunk = ByteArray(64 * 1024) { 'a'.code.toByte() }
                repeat(SIZE / chunk.size) { channel.writeFully(chunk) }
            } finally {
                if (attempt == 1) firstEnded.complete(Unit)
            }
        }

        companion object {
            const val SIZE = 4 * 1024 * 1024
        }
    }

    /** Reads and drops [r]'s body; returns its length. */
    private suspend fun drain(r: io.kuicksilver.http2.runtime.H2ServerStream): Long {
        var n = 0L
        val buf = ByteArray(64 * 1024)
        while (true) {
            val k = r.body.readAvailable(buf, 0, buf.size)
            if (k < 0) return n
            n += k
        }
    }

    /**
     * A body from a writer (replayable: each attempt runs its own writer into its own channel) whose stream the server
     * refuses after the body started: the request goes again with a new writer, and the first attempt's writer ends
     * instead of waiting for ever on a channel nobody reads. It runs in the call's context, so it held the call's Job open:
     * the call did not end, and the stream of the attempt that answered was not released. The HTTP/2 twin of
     * ClientKillSwitchTest.writerBodyOfARefusedAttemptEndsAndTheConnectionIsReleased.
     */
    @Test fun negative_writerBodyOfARefusedAttemptEnds() =
        clientTest {
            val n = AtomicInt(0)
            tlsH2WithSilentUdp(onRequest = { _, r ->
                if (n.addAndFetch(1) == 1) {
                    r.body.readByteArray(64 * 1024) // the body is on its way
                    r.reset(Http2ErrorCode.REFUSED_STREAM)
                } else {
                    ok(r, drain(r).toString())
                }
            }) { port, _ ->
                testClient().use { c ->
                    val body = WriterBody()
                    val r =
                        withTimeoutOrNull(20.seconds) { c.post("https://127.0.0.1:$port/") { setBody(body) } }
                            ?: fail("the call never ended (writers started: ${body.started.load()})")
                    assertEquals(WriterBody.SIZE.toString(), r.bodyAsText(), "the repeated request carried the whole body")
                    assertEquals(2, body.started.load(), "each attempt ran its own writer")
                    withTimeoutOrNull(5.seconds) { body.firstEnded.await() } ?: fail("the refused attempt's writer never ended")
                    // the call's Job, which gives the answering attempt's stream back, completes
                    withTimeoutOrNull(5.seconds) { r.call.coroutineContext[Job]!!.join() } ?: fail("the call's Job never completed")
                }
            }
        }

    /**
     * The same for an attempt that got its answer: a final response that comes before the body was sent (RFC 9113 section
     * 8.1: the server may then stop the request with RST_STREAM NO_ERROR) ends the sending, and with it the writer.
     */
    @Test fun negative_writerBodyOfAnEarlyAnswerEnds() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r ->
                // answered once the body is on its way: a final response that came first would leave the writer unstarted
                // (H2Exchange sends no body then), and this test is about a writer that runs
                r.body.readByteArray(64 * 1024)
                r.respond(413, listOf("content-type" to "text/plain"))
                r.sendBody(ByteReadChannel("too large".encodeToByteArray()))
                r.reset(Http2ErrorCode.NO_ERROR)
            }) { port, _ ->
                testClient().use { c ->
                    val body = WriterBody()
                    val r =
                        withTimeoutOrNull(20.seconds) { c.post("https://127.0.0.1:$port/") { setBody(body) } }
                            ?: fail("the call never ended")
                    assertEquals(413, r.status.value)
                    assertEquals("too large", r.bodyAsText())
                    assertEquals(1, body.started.load())
                    withTimeoutOrNull(5.seconds) { body.firstEnded.await() } ?: fail("the answered attempt's writer never ended")
                    withTimeoutOrNull(5.seconds) { r.call.coroutineContext[Job]!!.join() } ?: fail("the call's Job never completed")
                }
            }
        }

    /**
     * A body of [bytes] that declares [length], from the application's channel or from a writer. With [first], its bytes
     * come only once that returns: the channel is filled by a coroutine of [scope], the writer waits before it writes.
     */
    private fun declared(
        length: Long,
        bytes: String,
        writer: Boolean,
        scope: kotlinx.coroutines.CoroutineScope? = null,
        first: (suspend () -> Unit)? = null,
    ): io.ktor.http.content.OutgoingContent =
        if (writer) {
            object : io.ktor.http.content.OutgoingContent.WriteChannelContent() {
                override val contentLength: Long = length

                override suspend fun writeTo(channel: io.ktor.utils.io.ByteWriteChannel) {
                    first?.invoke()
                    channel.writeStringUtf8(bytes)
                }
            }
        } else {
            object : io.ktor.http.content.OutgoingContent.ReadChannelContent() {
                override val contentLength: Long = length

                override fun readFrom(): ByteReadChannel {
                    if (first == null) return ByteReadChannel(bytes.encodeToByteArray())
                    val ch = ByteChannel()
                    checkNotNull(scope).launch {
                        try {
                            first()
                            ch.writeStringUtf8(bytes)
                            ch.flushAndClose()
                        } catch (e: Throwable) {
                            ch.cancel(e) // the check cancelled the channel past the declared length: the write fails, quietly
                        }
                    }
                    return ch
                }
            }
        }

    /**
     * The server's side of the content-length tests: [arrived] gets each request's stream id as its head arrives, then the
     * request's content is read to its end and [outcomes] gets its declared length and how it ended. The runtime's own
     * check of the declared length is not what is under test: it reads what comes, and how it ends.
     */
    private suspend fun lengthProbe(
        r: io.kuicksilver.http2.runtime.H2ServerStream,
        arrived: kotlinx.coroutines.channels.SendChannel<Int>,
        outcomes: kotlinx.coroutines.channels.SendChannel<String>,
    ) {
        arrived.send(r.id)
        var n = 0L
        val end =
            try {
                n = drain(r)
                "ended"
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Throwable) {
                if ((e as? Http2Exception.StreamReset)?.code == Http2ErrorCode.CANCEL) "reset with CANCEL" else "failed: $e"
            }
        outcomes.send("${r.contentLength}: $end")
        if (end == "ended") ok(r, n.toString())
    }

    /**
     * A request body is held to the `content-length` it was sent with, as over HTTP/1.1 (H1FailedBodyTest) and HTTP/3
     * (RFC 9113 section 8.1.1: a request whose content-length "does not equal the sum of the DATA frame payload lengths"
     * is malformed, and a client must not generate one): a body that ends short, or has more, is never sent as complete.
     * The call fails with the body's own error, the stream is reset with CANCEL, and no byte past the declared length goes
     * out. Before, the short or long body went out with END_STREAM, and the call failed with the server's PROTOCOL_ERROR
     * (or succeeded against a server that does not check).
     *
     * Each body gives its bytes only once the server holds the request: a body that failed before the writer wrote the
     * request's HEADERS sends nothing at all (the next test), and the server would have no stream to report on (seen on an
     * API 24 emulator).
     */
    @Test fun negative_aBodyOfAnotherLengthThanItsContentLengthIsNotSentAsComplete() =
        clientTest {
            coroutineScope {
                val arrived = kotlinx.coroutines.channels.Channel<Int>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                val outcomes = kotlinx.coroutines.channels.Channel<String>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                val held: suspend () -> Unit = { withTimeout(10.seconds) { arrived.receive() } }
                tlsH2WithSilentUdp(onRequest = { _, r -> lengthProbe(r, arrived, outcomes) }) { port, _ ->
                    testClient().use { c ->
                        for (writer in listOf(false, true)) {
                            val scope = this@coroutineScope
                            val url = "https://127.0.0.1:$port/"
                            val short = assertFails { c.post(url) { setBody(declared(5, "abc", writer, scope, held)) } }
                            assertIs<IllegalStateException>(short, "writer=$writer")
                            assertTrue("fewer bytes than its Content-Length 5" in short.message.orEmpty(), "writer=$writer: $short")
                            assertEquals("5: reset with CANCEL", withTimeout(10.seconds) { outcomes.receive() }, "writer=$writer")
                            val long = assertFails { c.post(url) { setBody(declared(3, "abcdef", writer, scope, held)) } }
                            assertIs<IllegalStateException>(long, "writer=$writer")
                            assertTrue("more bytes than its Content-Length 3" in long.message.orEmpty(), "writer=$writer: $long")
                            assertEquals("3: reset with CANCEL", withTimeout(10.seconds) { outcomes.receive() }, "writer=$writer")
                        }
                        // the attack on the check: a body of exactly its length, and one without a declared length, go through
                        assertEquals("3", c.post("https://127.0.0.1:$port/") { setBody(declared(3, "abc", writer = false)) }.bodyAsText())
                        assertEquals("3: ended", outcomes.receive())
                        assertEquals("0", c.post("https://127.0.0.1:$port/") { setBody(declared(0, "", writer = true)) }.bodyAsText())
                        assertEquals("0: ended", outcomes.receive())
                        val unknown =
                            object : io.ktor.http.content.OutgoingContent.ReadChannelContent() {
                                override fun readFrom() = ByteReadChannel("abcdef".encodeToByteArray())
                            }
                        assertEquals("6", c.post("https://127.0.0.1:$port/") { setBody(unknown) }.bodyAsText())
                        assertEquals("-1: ended", outcomes.receive())
                    }
                }
            }
        }

    /**
     * A body of another length than its content-length that fails before the connection's writer took the request's
     * HEADERS (a slow device: the body's source is read at once, the writer comes later) sends nothing of the request: its
     * HEADERS and DATA are dropped from the queue, and no RST_STREAM goes out on a stream that is idle to the server (RFC
     * 9113 sections 5.1 and 6.4: a PROTOCOL_ERROR of the connection). The stream's identifier is used up, which section
     * 5.1.1 allows (the next stream closes it), and the connection goes on: the next request takes the identifier after it
     * on the same connection, and the server never saw the dropped ones, so no request of the wrong length reached it.
     */
    @Test fun negative_aBodyOfAnotherLengthThatFailsBeforeItsHeadersAreWrittenSendsNothing() =
        clientTest {
            coroutineScope {
                val arrived = kotlinx.coroutines.channels.Channel<Int>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                val outcomes = kotlinx.coroutines.channels.Channel<String>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                val server = CompletableDeferred<io.kuicksilver.http2.runtime.H2ServerConnection>()
                tlsH2WithSilentUdp(
                    onConnection = { _, conn -> server.complete(conn) },
                    onRequest = { _, r -> lengthProbe(r, arrived, outcomes) },
                ) { port, _ ->
                    testClient().use { c ->
                        val hold = kotlin.concurrent.atomics.AtomicBoolean(false)
                        var parked = CompletableDeferred<Unit>()
                        var go = CompletableDeferred<Unit>()
                        var h2: io.kuicksilver.http2.runtime.H2ClientConnection? = null
                        // the hook runs at the start of each writer pass, before the pass takes frames from the core: a pass that
                        // began before the hold was set still writes what it finds, the request's HEADERS among them (seen on an
                        // API 35 emulator). So the hold counts only once a pass stopped in it ([parked]).
                        engine(c).h1.afterH2StartForTest = { client, _ ->
                            h2 = client
                            client.writerPassForTest = {
                                if (hold.load()) {
                                    parked.complete(Unit)
                                    go.await()
                                }
                            }
                        }
                        engine(c).h1.h2HealthAfterIdleMillis = Long.MAX_VALUE // no health PING of the pool's waits behind the hold
                        assertEquals("3", c.post("https://127.0.0.1:$port/") { setBody(declared(3, "abc", writer = false)) }.bodyAsText())
                        assertEquals("3: ended", outcomes.receive())
                        val firstId = arrived.receive()
                        val pool = engine(c).h1.h2
                        val connection = pool.connectionsForTest().single()
                        var dropped = 0
                        for (writer in listOf(false, true)) {
                            for ((length, bytes) in listOf(5L to "abc", 3L to "abcdef")) {
                                // the writer takes nothing until the call failed: the body fails before its request's HEADERS
                                parked = CompletableDeferred()
                                go = CompletableDeferred()
                                hold.store(true)
                                // a PING wakes the writer: a pass under way ends, the next one stops in the hook before it takes
                                // anything queued after this point (the PING waits too, and is answered after the hold)
                                val ping = async { h2!!.checkHealth(10_000) }
                                withTimeout(10.seconds) { parked.await() }
                                val failed = runCatching { c.post("https://127.0.0.1:$port/") { setBody(declared(length, bytes, writer)) } }
                                hold.store(false)
                                go.complete(Unit)
                                assertTrue(ping.await(), "the held PING is answered: the connection is sound")
                                val e = failed.exceptionOrNull()
                                assertIs<IllegalStateException>(e, "writer=$writer, $length: $e")
                                assertTrue("bytes than its Content-Length $length" in e.message.orEmpty(), "writer=$writer: $e")
                                dropped++
                            }
                        }
                        // the connection goes on: the next request is the server's next stream, on the same connection
                        assertEquals("3", c.post("https://127.0.0.1:$port/") { setBody(declared(3, "abc", writer = true)) }.bodyAsText())
                        assertEquals("3: ended", outcomes.receive(), "the server saw no stream of the failed requests")
                        assertEquals(firstId + 2 * (dropped + 1), arrived.receive(), "each failed request used up its stream identifier")
                        // the dropped streams' HEADERS, had they gone out, came before this one's (lower identifiers, in order)
                        assertEquals(2L, server.await().requestsTaken.value, "the server took only the two whole requests")
                        val more = arrived.tryReceive().getOrNull() to outcomes.tryReceive().getOrNull()
                        assertEquals(null to null, more, "nothing else reached the server")
                        assertFalse(server.await().isClosed, "no connection error: ${server.await().closeCause}")
                        assertTrue(connection === pool.connectionsForTest().single(), "the request went on the same connection")
                    }
                }
            }
        }

    /**
     * RFC 9113 section 8.7: a pooled connection that is lost under a reserved stream (the server fails its side: its TLS
     * layer sends internal_error, and the client's TLS layer reports the loss) never carried the request, which is
     * repeated on a new connection and succeeds. The connection had worked (the server's SETTINGS came), so a TLS failure
     * among the loss's causes is no reason to give up, unlike a handshake refusal (ClientMissingCertificateTest).
     */
    @Test fun aPooledConnectionLostUnderAReservedStreamIsRepeated() =
        clientTest {
            val drop = CompletableDeferred<Unit>()
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { index, _, input, output ->
                if (index == 0) {
                    launch {
                        drop.await()
                        output.cancel(kotlinx.io.IOException("the server's handler failed")) // internal_error, then FIN
                    }
                }
                rawH2Server(input, output)
            }) { port ->
                val listener = EventRecorder()
                testClient(engine = { observability { eventListener = listener } }).use { c ->
                    assertEquals(200, c.get("https://127.0.0.1:$port/1").status.value)
                    val pool = engine(c).h1
                    val first = pool.h2.connectionsForTest().single()
                    val once = AtomicInt(0)
                    pool.obtainedForTest = {
                        // the second call holds its reserved stream on the pooled connection while that connection is lost
                        if (once.addAndFetch(1) == 1) {
                            drop.complete(Unit)
                            withTimeout(10.seconds) { first.client.awaitClosed() }
                        }
                    }
                    val r = c.get("https://127.0.0.1:$port/2")
                    assertEquals(200, r.status.value)
                    assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the request went again on a new connection")
                    assertEquals(1, listener.retries.size, "${listener.retries}")
                }
            }
        }

    /**
     * A repeat must not wait for its own first attempt: the refused stream is released before the request goes again, so
     * with one stream and one connection allowed the repeat takes that stream (not a connect timeout).
     */
    @Test fun refusedStreamRepeatAtTheRouteLimit() =
        clientTest {
            val n = AtomicInt(0)
            tlsH2WithSilentUdp(
                settings =
                    http2Settings {
                        maxConcurrentStreams = 1
                    },
                onRequest = { _, r ->
                    if (n.addAndFetch(1) == 1) r.reset(Http2ErrorCode.REFUSED_STREAM) else ok(r)
                },
            ) { port, log ->
                testClient(engine = {
                    pool { maxConnectionsPerRoute = 1 }
                    connectTimeout = 3.seconds
                }).use { c ->
                    assertEquals("h2", c.post("https://127.0.0.1:$port/") { setBody("payload") }.bodyAsText())
                    assertEquals(1, log.acceptCount)
                }
            }
        }

    /**
     * A GOAWAY at the route limit: the connection's refused stream is released at once, so the drained connection closes,
     * gives its slot back, and the repeat opens the route's one new connection.
     */
    @Test fun goAwayRepeatAtTheRouteLimit() =
        clientTest {
            val conns =
                kotlinx.coroutines.channels.Channel<io.kuicksilver.http2.runtime.H2ServerConnection>(
                    kotlinx.coroutines.channels.Channel.UNLIMITED,
                )
            tlsH2WithSilentUdp(onConnection = { _, c -> conns.send(c) }, onRequest = { index, r ->
                if (index == 0) {
                    conns.receive().goAway(Http2ErrorCode.NO_ERROR)
                    r.reset(Http2ErrorCode.REFUSED_STREAM)
                } else {
                    ok(r)
                }
            }) { port, log ->
                testClient(engine = {
                    pool { maxConnectionsPerRoute = 1 }
                    connectTimeout = 3.seconds
                }).use { c ->
                    assertEquals("h2", c.post("https://127.0.0.1:$port/") { setBody("payload") }.bodyAsText())
                    assertEquals(2, log.acceptCount)
                }
            }
        }

    @Test fun nonIdempotentNotRetriedWhenProcessed() =
        clientTest {
            val n = AtomicInt(0)
            tlsH2WithSilentUdp(onRequest = { _, r ->
                n.addAndFetch(1)
                r.reset(Http2ErrorCode.INTERNAL_ERROR)
            }) { port, _ ->
                testClient().use { c ->
                    val e = assertFailsWith<Http2Exception.StreamReset> { c.post("https://127.0.0.1:$port/") { setBody("x") } }
                    assertEquals(Http2ErrorCode.INTERNAL_ERROR, e.code)
                    assertEquals(1, n.load())
                }
            }
        }

    /**
     * The class of Netty's 1d60263 (a graceful close that never completed when the last request buffered above
     * SETTINGS_MAX_CONCURRENT_STREAMS failed) at the pool: with the route's one connection full (one stream) and no room for a
     * second, two requests wait when the server sends GOAWAY with the last stream of the one in flight (RFC 9113 section
     * 6.8) and keeps the connection open. They never opened a stream there, so they do not hold its end: once the stream
     * in flight is answered the client closes the connection itself, its slot comes back, and they go on the route's new
     * connection; the last one cancelled while it waits leaves no waiter behind.
     */
    @Test fun goAwayWithRequestsQueuedAboveTheStreamLimitClosesAndMovesThem() =
        clientTest {
            for (cancelLast in listOf(false, true)) {
                val arrived = CompletableDeferred<Unit>()
                val goAway = CompletableDeferred<Unit>()
                val firstEnded = CompletableDeferred<Unit>()
                val accepted = AtomicInt(0)
                tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { index, _, input, output ->
                    accepted.addAndFetch(1)
                    if (index == 0) {
                        rawH2Server(
                            input,
                            output,
                            maxConcurrentStreams = 1,
                            goAwayAfterFirst = goAway,
                            onFirst = { arrived.complete(Unit) },
                        )
                        firstEnded.complete(Unit) // the client closed it
                    } else {
                        rawH2Server(input, output, maxConcurrentStreams = 1)
                    }
                }) { port ->
                    testClient(engine = {
                        pool { maxConnectionsPerRoute = 1 }
                        connectTimeout = 10.seconds
                    }).use { c ->
                        val pool = engine(c).h1.pool
                        coroutineScope {
                            val first = async { c.get("https://127.0.0.1:$port/1").status.value }
                            withTimeout(10.seconds) { arrived.await() } // its HEADERS are in: the connection is full
                            val before = pool.queuedForTest.value
                            val second = async { c.get("https://127.0.0.1:$port/2").status.value }
                            val third = async { c.get("https://127.0.0.1:$port/3").status.value }
                            withTimeout(10.seconds) { pool.queuedForTest.first { it >= before + 2 } }
                            if (cancelLast) third.cancel()
                            goAway.complete(Unit)
                            assertEquals(200, withTimeout(10.seconds) { first.await() })
                            withTimeout(10.seconds) { firstEnded.await() } // closed by the client: the server never closes it
                            assertEquals(200, withTimeout(10.seconds) { second.await() })
                            if (cancelLast) {
                                assertTrue(third.isCancelled)
                            } else {
                                assertEquals(200, withTimeout(10.seconds) { third.await() })
                            }
                            assertEquals(2, accepted.load(), "cancelLast = $cancelLast")
                        }
                        assertEquals(0, pool.waiterCount, "a waiter left behind (cancelLast = $cancelLast)")
                    }
                }
            }
        }

    @Test fun goAwayMovesNewRequestsToANewConnection() =
        clientTest {
            val conns =
                kotlinx.coroutines.channels.Channel<io.kuicksilver.http2.runtime.H2ServerConnection>(
                    kotlinx.coroutines.channels.Channel.UNLIMITED,
                )
            tlsH2WithSilentUdp(onConnection = { _, conn -> conns.send(conn) }, onRequest = { _, r -> ok(r) }) { port, log ->
                testClient().use { c ->
                    assertEquals("h2", c.get("https://127.0.0.1:$port/").bodyAsText())
                    // the server goes away (RFC 9113 section 6.8): the client closes the drained connection...
                    conns.receive().shutdown()
                    assertEquals(0, withTimeout(10.seconds) { log.ended.receive() })
                    // ...and the next request opens a new one
                    assertEquals("h2", c.get("https://127.0.0.1:$port/").bodyAsText())
                    assertEquals(2, log.acceptCount)
                }
            }
        }

    @Test fun negative_http11RequiredFallsBackAndMarks() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> r.reset(Http2ErrorCode.HTTP_1_1_REQUIRED) }, h1 = { _, input, output ->
                while (true) {
                    if (readRequest(input).isEmpty()) break
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                }
            }) { port, log ->
                testClient().use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("h1", r.bodyAsText())
                    val d = r.kuicksilverDiagnostics!!
                    assertEquals(FallbackReason.H2Refused, d.fallback)
                    assertEquals(2, d.attempts)
                    // the route is marked: the next request offers only http/1.1 and goes there at once
                    val r2 = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r2.version)
                    assertEquals(FallbackReason.H2Refused, r2.kuicksilverDiagnostics!!.fallback)
                    assertEquals(1, r2.kuicksilverDiagnostics!!.attempts)
                    assertEquals(listOf<String?>("h2", "http/1.1"), log.protocols.take(2))
                }
            }
        }

    /**
     * RST_STREAM(HTTP_1_1_REQUIRED) on a POST's own stream: the server may have processed it, so it is not sent again over
     * HTTP/1.1 (RFC 9110 section 9.2.2; owner decision). The call fails with an error that says so, the route is marked,
     * and the next POST goes straight over HTTP/1.1 and succeeds.
     */
    @Test fun negative_http11RequiredOnTheStreamDoesNotRepeatAPost() =
        clientTest {
            val h2Requests = AtomicInt(0)
            val h1Requests = AtomicInt(0)
            tlsH2WithSilentUdp(onRequest = { _, r ->
                h2Requests.addAndFetch(1)
                r.reset(Http2ErrorCode.HTTP_1_1_REQUIRED)
            }, h1 = { _, input, output ->
                while (true) {
                    if (readRequest(input).isEmpty()) break
                    h1Requests.addAndFetch(1)
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                }
            }) { port, _ ->
                testClient().use { c ->
                    val e = assertFailsWith<Http11RequiredException> { c.post("https://127.0.0.1:$port/") { setBody("once") } }
                    assertTrue("HTTP/1.1" in e.message!!)
                    assertEquals(1, h2Requests.load())
                    assertEquals(0, h1Requests.load(), "the POST must not be repeated over HTTP/1.1: $e")
                    val r = c.post("https://127.0.0.1:$port/") { setBody("again") }
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("h1", r.bodyAsText())
                    assertEquals(1, h2Requests.load())
                }
            }
        }

    /** HTTP_1_1_REQUIRED on the whole connection (its GOAWAY) does the same as on the stream (RFC 9113 section 7). */
    @Test fun http11RequiredOnTheConnection() =
        clientTest {
            val conns =
                kotlinx.coroutines.channels.Channel<io.kuicksilver.http2.runtime.H2ServerConnection>(
                    kotlinx.coroutines.channels.Channel.UNLIMITED,
                )
            tlsH2WithSilentUdp(onConnection = { _, c -> conns.send(c) }, onRequest = { _, _ ->
                conns.receive().goAway(Http2ErrorCode.HTTP_1_1_REQUIRED)
                kotlinx.coroutines.awaitCancellation()
            }, h1 = { _, input, output ->
                while (true) {
                    if (readRequest(input).isEmpty()) break
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                }
            }) { port, _ ->
                testClient().use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals(FallbackReason.H2Refused, r.kuicksilverDiagnostics!!.fallback)
                }
            }
        }

    /**
     * A GOAWAY with HTTP_1_1_REQUIRED whose last stream is this POST's: the server may have processed it (RFC 9113 section
     * 8.7, RFC 9110 section 9.2.2), so it is not sent again; the call fails and the route is marked (the next request goes
     * over HTTP/1.1).
     */
    @Test fun negative_http11RequiredGoAwayDoesNotRepeatAProcessedPost() =
        clientTest {
            val h2Posts = AtomicInt(0)
            val h1Requests = AtomicInt(0)
            val conns =
                kotlinx.coroutines.channels.Channel<io.kuicksilver.http2.runtime.H2ServerConnection>(
                    kotlinx.coroutines.channels.Channel.UNLIMITED,
                )
            tlsH2WithSilentUdp(onConnection = { _, c -> conns.send(c) }, onRequest = { _, r ->
                h2Posts.addAndFetch(1) // processed
                conns.receive().goAway(Http2ErrorCode.HTTP_1_1_REQUIRED)
                kotlinx.coroutines.awaitCancellation()
            }, h1 = { _, input, output ->
                while (true) {
                    if (readRequest(input).isEmpty()) break
                    h1Requests.addAndFetch(1)
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                }
            }) { port, _ ->
                testClient().use { c ->
                    // the same typed error as on the stream (owner decision): the route is HTTP/1.1 now, the call may be repeated
                    assertFailsWith<Http11RequiredException> { c.post("https://127.0.0.1:$port/") { setBody("once") } }
                    assertEquals(1, h2Posts.load())
                    assertEquals(0, h1Requests.load(), "the POST must not be repeated over HTTP/1.1")
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals(FallbackReason.H2Refused, r.kuicksilverDiagnostics!!.fallback)
                }
            }
        }

    /**
     * A new connection whose server allows no stream (SETTINGS_MAX_CONCURRENT_STREAMS 0) is a refusal, and the call says
     * so: not the end of the connection the client then shuts down ("GOAWAY and no streams left").
     */
    @Test fun negative_aServerThatAllowsNoStreamIsARefusal() =
        clientTest {
            tlsH2WithSilentUdp(settings = io.kuicksilver.http2.http2Settings { maxConcurrentStreams = 0 }, onRequest = { _, r ->
                ok(r)
            }) { port, _ ->
                testClient().use { c ->
                    engine(c).h1.afterH2StartForTest = { client, _ -> client.awaitServerSettings() }
                    val e = assertFails { c.get("https://127.0.0.1:$port/") }
                    assertEquals(REFUSAL, e.message, "$e")
                }
            }
        }

    /** The same for a GOAWAY (NO_ERROR, last stream 0) right after the server's preface. */
    @Test fun negative_anImmediateGoAwayIsARefusal() =
        clientTest {
            tlsH2WithSilentUdp(onConnection = { _, c -> c.goAway(Http2ErrorCode.NO_ERROR) }, onRequest = { _, r -> ok(r) }) { port, _ ->
                testClient().use { c ->
                    engine(c).h1.afterH2StartForTest = { client, _ -> client.awaitClosed() }
                    val e = assertFails { c.get("https://127.0.0.1:$port/") }
                    assertEquals(REFUSAL, e.message, "$e")
                }
            }
        }

    /**
     * rv-plat13 m-4: an HTTP_1_1_REQUIRED the server did not process (its GOAWAY's last stream is below the request's,
     * RFC 9113 section 8.7) sends the request again over HTTP/1.1 without spending the call's one repeat of a request that
     * went out (claimSentRepeat).
     */
    @Test fun negative_aNotProcessedHttp11RequiredSpendsNoRepeat() =
        clientTest {
            tlsWithSilentUdp(listOf("h2", "http/1.1"), silentUdp = false, handler = { _, negotiated, input, output ->
                if (negotiated == "h2") {
                    output.writeFully(byteArrayOf(0, 0, 0, 4, 0, 0, 0, 0, 0)) // SETTINGS
                    output.flush()
                    input.readByteArray(24) // the client's preface
                    // its frames up to the request's HEADERS (type 1): the request is on its stream
                    while (true) {
                        val head = input.readByteArray(9)
                        val length = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                        input.readByteArray(length)
                        if (head[3].toInt() == 1) break
                    }
                    // GOAWAY, last stream 0, HTTP_1_1_REQUIRED (0xd): stream 1 was not processed
                    output.writeFully(byteArrayOf(0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0d))
                    output.flush()
                    runCatching { input.readBuffer() }
                } else {
                    while (true) {
                        if (readRequest(input).isEmpty()) break
                        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                    }
                }
            }) { port ->
                val seen = SeenAttributes()
                testClient(engine = { observability { eventListener = seeing(seen) } }).use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("h1", r.bodyAsText())
                }
                assertFalse(checkNotNull(seen.attributes).contains(SentRepeatKey), "the not-processed request spent the call's repeat")
            }
        }

    /** A GOAWAY with HTTP_1_1_REQUIRED before any request: the connection is unusable at once, and HTTP/1.1 serves the call. */
    @Test fun http11RequiredBeforeTheFirstRequest() =
        clientTest {
            tlsH2WithSilentUdp(onConnection = {
                _,
                c,
                ->
                c.goAway(Http2ErrorCode.HTTP_1_1_REQUIRED)
            }, onRequest = { _, r -> ok(r) }, h1 = { _, input, output ->
                while (true) {
                    if (readRequest(input).isEmpty()) break
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                }
            }) { port, _ ->
                testClient().use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("h1", r.bodyAsText())
                    assertEquals(FallbackReason.H2Refused, r.kuicksilverDiagnostics!!.fallback)
                }
            }
        }

    /**
     * HTTP_1_1_REQUIRED that has ended the connection, its TCP socket closed, before the pool takes it (a race the GOAWAY
     * won on Android CI): the call falls back to HTTP/1.1, and nothing of the HTTP/2 connection stays behind. What it
     * guards is that path, the hand-out of a connection already ended; that a socket's addresses stay readable after its
     * close is SocketAddressAfterCloseTest's (kuicksilver-ktor-network).
     */
    @Test fun http11RequiredThatClosedTheConnectionBeforeItIsPooled() =
        clientTest {
            tlsH2WithSilentUdp(onConnection = {
                _,
                c,
                ->
                c.goAway(Http2ErrorCode.HTTP_1_1_REQUIRED)
            }, onRequest = { _, r -> ok(r) }, h1 = { _, input, output ->
                while (true) {
                    if (readRequest(input).isEmpty()) break
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                }
            }) { port, _ ->
                testClient().use { c ->
                    val pool = engine(c).h1
                    var started = 0
                    pool.afterH2StartForTest = { client, tcp ->
                        started++
                        client.awaitClosed() // the GOAWAY was read and the transport's close begun
                        tcp.socketContext.join() // the TCP socket is closed
                    }
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("h1", r.bodyAsText())
                    assertEquals(FallbackReason.H2Refused, r.kuicksilverDiagnostics!!.fallback)
                    assertEquals(1, started)
                    assertEquals(0, pool.h2.connectionCount)
                    withTimeout(5.seconds) { pool.h2JobsForTest.toList().forEach { it.join() } }
                    assertEquals(emptyList(), pool.h2JobsForTest.toList())
                }
            }
        }

    /** The engine's hard close of an HTTP/2 connection is a LocalClose: this side ended it, whatever its message says. */
    @Test fun aHardCloseByTheClientIsALocalClose() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, _ ->
                testClient().use { c ->
                    val started = mutableListOf<io.kuicksilver.http2.runtime.H2ClientConnection>()
                    engine(c).h1.afterH2StartForTest = { client, _ -> started += client }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, c.get("https://127.0.0.1:$port/").version)
                    val client = started.single()
                    io.kuicksilver.ktor.client.h2
                        .H2Conn(client, "route", 0L)
                        .close() // the hard close (closeTransport)
                    withTimeout(5.seconds) { client.awaitClosed() }
                    // the cause of the connection's Http2Exception.ConnectionClosed
                    val end =
                        generateSequence(client.closeCause) { it.cause }
                            .filterIsInstance<ConnectionEndedException>()
                            .firstOrNull()
                    assertIs<ConnectionEndedException.LocalClose>(end, "${client.closeCause}")
                    assertEquals("the HTTP/2 connection was closed by the client", end.message)
                }
            }
        }

    /**
     * A server that sends GOAWAY (last stream 0) on every new connection: the call fails after at most three connections
     * (one, when the GOAWAY arrives with the server's SETTINGS; else the two repeats of a request not processed), never a
     * connection storm within the connect timeout.
     */
    @Test fun negative_newConnectionThatTakesNoRequestFailsTheCall() =
        clientTest {
            tlsH2WithSilentUdp(onConnection = { _, c -> c.goAway(Http2ErrorCode.NO_ERROR) }, onRequest = { _, r -> ok(r) }) { port, log ->
                testClient().use { c ->
                    assertFailsWith<kotlinx.io.IOException> { c.get("https://127.0.0.1:$port/") }
                    assertTrue(log.acceptCount in 1..3, "connections: ${log.acceptCount}")
                }
            }
        }

    @Test fun negative_noServerSettingsWithinConnectTimeoutFails() =
        clientTest {
            // the server negotiates h2 and then says nothing: its preface must arrive within the connect timeout (RFC 9113
            // section 3.4)
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, _ ->
                runCatching { input.readBuffer() }
            }) { port ->
                testClient(engine = { connectTimeout = 500.milliseconds }).use { c ->
                    val e =
                        assertFailsWith<io.ktor.client.network.sockets.ConnectTimeoutException> { c.get("https://127.0.0.1:$port/") }
                    // the connect timeout that bounded the wait for the preface, the engine's own (no HttpTimeout installed)
                    assertTrue("connect_timeout=500 ms" in e.message.orEmpty(), "${e.message}")
                    // the connection was in the pool (the request went out before the server's preface): the call fails as
                    // the connection ends, and its slot comes back once its transport is closed, in the pool's own
                    // coroutine; unusable meanwhile, it takes no other request
                    withTimeout(5.seconds) { while (engine(c).h1.pool.liveCount != 0) kotlinx.coroutines.delay(10) }
                }
            }
        }

    /**
     * A connection set up under a capped budget (an endpoint's attempt late in its records phase, [ConnectBudget]) waits
     * for the server's preface only that long, and the call's failure names the budget it was cut to (rv-plat13 m-3: the
     * value the call was given): 300 ms here, not the 500 ms ct.
     */
    @Test fun negative_aPrefaceMissUnderACappedBudgetNamesTheBudgetItWasGiven() =
        clientTest {
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, _ ->
                runCatching { input.readBuffer() }
            }) { port ->
                testClient(engine = { connectTimeout = 500.milliseconds }).use { c ->
                    val e =
                        assertFailsWith<io.ktor.client.network.sockets.ConnectTimeoutException> {
                            c.get("https://127.0.0.1:$port/") {
                                attributes.put(
                                    ConnectBudgetKey,
                                    ConnectBudget.attempt(TimeSource.Monotonic, 500.milliseconds, 300.milliseconds),
                                )
                            }
                        }
                    assertTrue("connect_timeout=300 ms" in e.message.orEmpty(), "${e.message}")
                }
            }
        }

    /**
     * A connection-wide timer is the connection's, not one call's (rv-plat12 m-C): a call whose attempt has 300 ms left of
     * a 2 s connect timeout opens an HTTP/2 connection whose server never sends SETTINGS. The connection waits for the
     * preface with the full connect timeout (what TCP and TLS left of 2 s, not of 300 ms), while the call itself gives up
     * when its own budget ends: a connect timeout after about 300 ms, not 2 s.
     */
    @Test fun negative_aCappedCallLeavesTheConnectionItsWholePrefaceWait() =
        clientTest {
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, _ ->
                runCatching { input.readBuffer() }
            }) { port ->
                testClient(engine = { connectTimeout = 2.seconds }).use { c ->
                    val waits = mutableListOf<kotlin.time.Duration>()
                    engine(c).h1.prefaceTimeoutForTest = { it.also { wait -> waits += wait } }
                    val started =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    assertFailsWith<io.ktor.client.network.sockets.ConnectTimeoutException> {
                        c.get("https://127.0.0.1:$port/") {
                            attributes.put(ConnectBudgetKey, ConnectBudget.attempt(TimeSource.Monotonic, 2.seconds, 300.milliseconds))
                        }
                    }
                    val took = started.elapsedNow()
                    assertEquals(1, waits.size, "one SETTINGS wait: $waits")
                    assertTrue(waits[0] > 1.seconds, "the connection's SETTINGS wait got ${waits[0]}, a call's capped remainder")
                    assertTrue(took < 1200.milliseconds, "the capped call waited $took for the preface, past its 300 ms")
                }
            }
        }

    /**
     * The health PING of an idle pooled HTTP/2 connection is bounded by the connection's connect timeout (half of it), not
     * by a capped call's remainder (rv-plat12 m-C): a call with 40 ms left of a 4 s connect timeout PINGs with a 2 s bound,
     * and a PING that answers keeps the connection for everyone.
     */
    @Test fun negative_aCappedCallPingsWithTheConnectionsBound() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, _ ->
                testClient(engine = { connectTimeout = 4.seconds }).use { c ->
                    val e = engine(c)
                    assertEquals(HttpProtocolVersion.HTTP_2_0, c.get("https://127.0.0.1:$port/").version)
                    e.h1.h2HealthAfterIdleMillis = 0 // the next reuse is checked
                    val bounds = mutableListOf<Long>()
                    e.h1.healthTimeoutForTest = { bounds += it }
                    runCatching {
                        c.get("https://127.0.0.1:$port/") {
                            attributes.put(ConnectBudgetKey, ConnectBudget.attempt(TimeSource.Monotonic, 4.seconds, 40.milliseconds))
                        }
                    }
                    assertEquals(listOf(2_000L), bounds, "the health PING's bound")
                    assertEquals(1, e.h1.h2.connectionCount, "the connection stays for the next calls")
                    e.h1.h2HealthAfterIdleMillis = Long.MAX_VALUE
                    assertEquals("h2", c.get("https://127.0.0.1:$port/").bodyAsText())
                }
            }
        }

    /**
     * The wait for the server's SETTINGS gets what the connect timeout left after TCP and TLS, not the whole timeout again:
     * a server whose TLS handshake takes 3 s (it accepts late) and that then never sends its SETTINGS fails a call with an
     * 8 s connect timeout at about 8 s, not at about 11 s. The wait's deadline is read from the pool, not timed: about 5 s
     * (what the 3 s left; a slower host leaves less), against the whole 8 s before; the bound of 6.5 s is 1.5 s from each.
     * The 5 s the late accept leaves are for the handshake itself: with a 4 s timeout it had 1 s, and a host that took
     * longer timed out inside TLS, before any SETTINGS wait, which failed the count below, not the bug.
     */
    @Test fun negative_settingsWaitGetsWhatTheConnectTimeoutLeft() =
        clientTest {
            val accept = CompletableDeferred<Unit>()
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, acceptAfter = accept, handler = { _, _, input, _ ->
                runCatching { input.readBuffer() }
            }) { port ->
                testClient(engine = { connectTimeout = 8.seconds }).use { c ->
                    val waits = mutableListOf<kotlin.time.Duration>()
                    engine(c).h1.prefaceTimeoutForTest = { it.also { wait -> waits += wait } }
                    kotlinx.coroutines.coroutineScope {
                        // the slow TLS step: the server takes the connection 3 s late (a stand-in for a slow handshake)
                        launch {
                            kotlinx.coroutines.delay(3_000)
                            accept.complete(Unit)
                        }
                        assertFailsWith<io.ktor.client.network.sockets.ConnectTimeoutException> { c.get("https://127.0.0.1:$port/") }
                    }
                    assertEquals(1, waits.size, "one SETTINGS wait: $waits")
                    assertTrue(waits[0] < 6_500.milliseconds, "the SETTINGS wait got ${waits[0]} of the 8 s connect timeout after TLS")
                }
            }
        }

    /**
     * The request's HEADERS went out before the server's preface, which never came: a request whose content had started
     * does not fail as a connect timeout (`HttpRequestRetry` takes that for a request that never left and may send a POST
     * again), but with the connection's end (SETTINGS_TIMEOUT); one without content does (the existing test above).
     */
    @Test fun negative_noServerSettingsAfterTheBodyStartedIsNotAConnectTimeout() =
        clientTest {
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, _ ->
                runCatching { input.readBuffer() }
            }) { port ->
                testClient(engine = { connectTimeout = 500.milliseconds }).use { c ->
                    val e = assertFailsWith<Http2Exception.ConnectionClosed> { c.post("https://127.0.0.1:$port/") { setBody("payload") } }
                    assertEquals(Http2ErrorCode.SETTINGS_TIMEOUT, e.code)
                }
            }
        }

    /**
     * A server that sends its SETTINGS only after the first request arrived, with SETTINGS_MAX_CONCURRENT_STREAMS = 2, and
     * resets with PROTOCOL_ERROR any stream above it (RFC 9113 section 5.1.2 lets it): ten calls started together all succeed
     * on the route's one connection. Before the SETTINGS only the first request goes out; the others wait for them instead of opening
     * streams under the initial "unlimited" or connections of their own.
     */
    @Test fun burstBeforeTheServerSettingsStaysWithinTheirLimit() =
        clientTest {
            val calls = 10
            val violations = AtomicInt(0)
            val connections = AtomicInt(0)
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, output ->
                connections.addAndFetch(1)
                strictH2Server(input, output, limit = 2, total = calls) { violations.addAndFetch(1) }
            }) { port ->
                // one connection per route, so that the server sees every request (a second connection would also be fine,
                // but its server could not tell the last request it gets)
                testClient(engine = { pool { maxConnectionsPerRoute = 1 } }).use { c ->
                    val bodies =
                        coroutineScope {
                            (1..calls)
                                .map { i ->
                                    async { c.get("https://127.0.0.1:$port/$i").bodyAsText() }
                                }.awaitAll()
                        }
                    assertEquals(List(calls) { "" }, bodies)
                    assertEquals(0, violations.load(), "streams above the server's limit")
                    assertEquals(1, connections.load(), "connections")
                }
            }
        }

    /**
     * A raw HTTP/2 server: no SETTINGS until the first HEADERS arrived, then SETTINGS_MAX_CONCURRENT_STREAMS = [limit]. It
     * answers (`:status 200`, END_STREAM) once [limit] streams are open, or all that are open once [total] requests came; a
     * HEADERS above the limit is reset with PROTOCOL_ERROR and reported to [onViolation], and so is a second request that
     * came before the client acknowledged the SETTINGS (sent before the client knew the limit).
     */
    private suspend fun strictH2Server(
        input: io.ktor.utils.io.ByteReadChannel,
        output: io.ktor.utils.io.ByteWriteChannel,
        limit: Int,
        total: Int,
        onViolation: () -> Unit,
    ) {
        fun frame(
            type: Int,
            flags: Int,
            stream: Int,
            payload: ByteArray = ByteArray(0),
        ): ByteArray =
            byteArrayOf(
                (payload.size shr 16).toByte(),
                (payload.size shr 8).toByte(),
                payload.size.toByte(),
                type.toByte(),
                flags.toByte(),
                (stream ushr 24).toByte(),
                (stream shr 16).toByte(),
                (stream shr 8).toByte(),
                stream.toByte(),
            ) + payload
        runCatching {
            input.readByteArray(24) // the client preface
            var settingsSent = false
            var ackOwed = false
            var acked = false // the client acknowledged our SETTINGS: it knows the limit from here on
            val open = ArrayList<Int>()
            var seen = 0
            while (true) {
                val head = input.readByteArray(9)
                val len = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                val type = head[3].toInt() and 0xff
                val flags = head[4].toInt() and 0xff
                val stream =
                    ((head[5].toInt() and 0x7f) shl 24) or ((head[6].toInt() and 0xff) shl 16) or
                        ((head[7].toInt() and 0xff) shl 8) or (head[8].toInt() and 0xff)
                input.readByteArray(len)
                when {
                    type == 4 && flags and 1 == 0 -> {
                        if (settingsSent) output.writeFully(frame(4, 1, 0)) else ackOwed = true
                    }

                    type == 4 -> {
                        acked = true
                    }

                    type == 1 -> {
                        seen++
                        // a client writes our SETTINGS' acknowledgement before any field block it queues after them: a
                        // second request before it went out before the client knew the limit
                        if (!acked && seen > 1) onViolation()
                        if (!settingsSent) {
                            settingsSent = true
                            output.writeFully(frame(4, 0, 0, byteArrayOf(0, 3, 0, 0, 0, limit.toByte())))
                            if (ackOwed) output.writeFully(frame(4, 1, 0))
                        }
                        if (open.size >= limit) {
                            onViolation()
                            output.writeFully(frame(3, 0, stream, byteArrayOf(0, 0, 0, 1))) // RST_STREAM PROTOCOL_ERROR
                        } else {
                            open += stream
                        }
                        if (open.size == limit || seen == total) {
                            for (id in open) output.writeFully(frame(1, 0x5, id, byteArrayOf(0x88.toByte())))
                            open.clear()
                        }
                    }
                }
                output.flush()
            }
        }
    }

    @Test fun requestBodyRespectsPeerWindow() =
        clientTest {
            val size = 1 shl 20
            tlsH2WithSilentUdp(
                settings =
                    http2Settings {
                        initialStreamWindow = 16_384
                        maxStreamWindow = 16_384
                        initialConnectionWindow = 65_535
                    },
                onRequest = { _, r ->
                    val got = r.body.readBuffer().readByteArray()
                    ok(r, got.size.toString())
                },
            ) { port, _ ->
                testClient().use { c ->
                    val r = c.post("https://127.0.0.1:$port/") { setBody(ByteArray(size) { it.toByte() }) }
                    assertEquals(size.toString(), r.bodyAsText())
                }
            }
        }

    @Test fun largeResponseIsComplete() =
        clientTest {
            val size = 8 shl 20
            tlsH2WithSilentUdp(onRequest = { _, r ->
                r.respond(200, listOf("content-length" to size.toString()))
                r.sendBody(ByteReadChannel(ByteArray(size) { (it % 251).toByte() }))
            }) { port, _ ->
                testClient().use { c ->
                    val body =
                        c
                            .get("https://127.0.0.1:$port/")
                            .bodyAsChannel()
                            .readBuffer()
                            .readByteArray()
                    assertEquals(size, body.size)
                    assertContentEquals(ByteArray(size) { (it % 251).toByte() }, body)
                }
            }
        }

    @Test fun cancelSendsRstStreamCancel() =
        clientTest {
            val reset = CompletableDeferred<Http2ErrorCode>()
            tlsH2WithSilentUdp(onRequest = { _, r ->
                r.respond(200)
                val e = runCatching { r.sendBody(ByteReadChannel(ByteArray(64 shl 20))) }.exceptionOrNull()
                reset.complete((e as? Http2Exception.StreamReset)?.code ?: Http2ErrorCode.NO_ERROR)
            }) { port, _ ->
                testClient().use { c ->
                    c.prepareGet("https://127.0.0.1:$port/").execute { resp ->
                        val ch = resp.bodyAsChannel()
                        val buf = ByteArray(1024)
                        ch.readAvailable(buf, 0, buf.size)
                        // the application leaves the body: the call ends and the stream is reset (RFC 9113 section 8.1)
                    }
                    assertEquals(Http2ErrorCode.CANCEL, withTimeout(10.seconds) { reset.await() })
                }
            }
        }

    @Test fun webSocketGoesOverH1Only() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }, h1 = { _, input, _ -> readRequest(input) }) { port, log ->
                testClient(block = { install(WebSockets) }).use { c ->
                    runCatching { c.webSocket("wss://127.0.0.1:$port/ws") {} }
                    // no HTTP/2 connection to the origin yet: the WebSocket's own connection offers http/1.1 only (as
                    // Chromium's), so this server's h2 preference is not used (ClientH2WebSocketTest: RFC 8441 on one that is)
                    assertEquals("http/1.1", withTimeout(10.seconds) { log.accepted.receive() })
                    assertEquals(listOf<String?>("http/1.1"), log.protocols)
                }
            }
        }

    /**
     * A body that takes over the connection (OutgoingContent.ProtocolUpgrade, also inside a ContentWrapper) is never sent:
     * the call fails with UnsupportedContentTypeException before any connection (RFC 9113 section 8.6, RFC 9114 section
     * 4.5: HTTP/2 and HTTP/3 have no Upgrade; over HTTP/1.1 the engine hands no connection to the content). It failed over
     * HTTP/1.1 only after the request head, a request cut off, so the connection was reset: the server got a whole POST
     * without a body as far as it could tell (RFC 9112 section 6.3), and the reset could drop the client's TLS Finished
     * still queued in front of the socket (the client's handshake ends once the Finished is handed on, not once it was
     * sent), so the server's handshake failed and the server never saw the connection (protocolUpgradeBodyGoesOverH1Only
     * timed out on Android 7.0 in CI 14).
     */
    @Test fun negative_aProtocolUpgradeBodyFailsBeforeAnyConnection() =
        clientTest {
            val heads = kotlinx.coroutines.channels.Channel<String>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }, h1 = { _, input, _ ->
                heads.send(runCatching { readRequest(input) }.getOrElse { "failed: $it" })
            }) { port, log ->
                testClient().use { c ->
                    for (body in listOf(protocolUpgradeBody(), wrappedBody(protocolUpgradeBody()))) {
                        assertFailsWith<io.ktor.client.call.UnsupportedContentTypeException> {
                            withTimeout(10.seconds) { c.post("https://127.0.0.1:$port/upgrade") { setBody(body) } }
                        }
                    }
                    assertEquals(0, log.acceptCount, "a connection was made for a request that is never sent")
                    // the client's first connection is the next call's: h2, as the server prefers; no HTTP/1.1 one got a head
                    assertEquals(HttpProtocolVersion.HTTP_2_0, c.get("https://127.0.0.1:$port/").version)
                    assertEquals(listOf<String?>("h2"), log.protocols)
                    assertEquals(null, heads.tryReceive().getOrNull(), "an HTTP/1.1 connection got a request head")
                }
            }
        }

    @Test fun throughConnectProxyIsH2() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r) }) { port, _ ->
                ClientProxyTest().tunnelProxy(port) { proxyPort, head ->
                    testClient(
                        engine = {
                            proxy =
                                io.ktor.client.engine.ProxyBuilder
                                    .http(io.ktor.http.Url("http://127.0.0.1:$proxyPort"))
                        },
                    ).use { c ->
                        val r = c.get("https://127.0.0.1:$port/")
                        // ALPN is inside the TLS session with the origin: the tunnel carries HTTP/2
                        assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                        assertEquals(FallbackReason.Proxy, r.kuicksilverDiagnostics!!.fallback)
                        assertTrue(head().first().startsWith("CONNECT 127.0.0.1:$port"))
                    }
                }
            }
        }

    @Test fun socketTimeoutOnAStalledResponse() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r ->
                r.respond(200)
                kotlinx.coroutines.awaitCancellation()
            }) { port, _ ->
                testClient(block = { install(HttpTimeout) { socketTimeoutMillis = 300 } }).use { c ->
                    assertFailsWith<io.ktor.client.network.sockets.SocketTimeoutException> {
                        c.get("https://127.0.0.1:$port/").bodyAsText()
                    }
                    // the connection outlives one stalled stream
                    assertEquals(1, engine(c).h1.h2.connectionCount)
                }
            }
        }

    /**
     * Found by the engine interop bench (kuicksilver-engine-interop, against Ktor's Netty server): a request timeout while
     * the body arrives fails the body read with the timeout (HttpRequestTimeoutException), as over HTTP/1.1 and HTTP/3,
     * not with the stream's own "the call ended" cancellation.
     */
    @Test fun requestTimeoutDuringTheBodyIsReportedAsSuch() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r ->
                r.respond(200)
                val body =
                    io.ktor.utils.io
                        .ByteChannel()
                body.writeFully(ByteArray(10))
                body.flush()
                r.sendBody(body) // the rest never comes
            }) { port, _ ->
                testClient(block = { install(HttpTimeout) { requestTimeoutMillis = 500 } }).use { c ->
                    // the saved body (get) and a streamed one (execute) alike
                    assertFailsWith<io.ktor.client.plugins.HttpRequestTimeoutException> { c.get("https://127.0.0.1:$port/").bodyAsText() }
                    val e =
                        assertFailsWith<Throwable> {
                            c.prepareGet("https://127.0.0.1:$port/").execute { it.bodyAsChannel().readBuffer() }
                        }
                    assertTrue(
                        e is io.ktor.client.plugins.HttpRequestTimeoutException ||
                            e.cause is io.ktor.client.plugins.HttpRequestTimeoutException,
                        "the body failed with $e",
                    )
                }
            }
        }

    /** Events of interest, in order. */
    private class EventRecorder : KuicksilverEventListener() {
        val order = ArrayList<String>()
        val acquired = ArrayList<Pair<HttpProtocolVersion, Boolean>>()
        val selected = ArrayList<HttpProtocolVersion>()
        val raceWinners = ArrayList<HttpProtocolVersion>()
        val retries = ArrayList<Throwable>()

        private val lock =
            io.kuicksilver.ktor.client.h1
                .SpinLock()

        private fun add(s: String) = lock.withLock { order += s }

        override fun protocolSelected(
            request: HttpRequestData,
            protocol: HttpProtocolVersion,
            reason: ProtocolReason,
        ) {
            add("protocolSelected")
            synchronizedAdd { selected += protocol }
        }

        override fun connectionAcquired(
            request: HttpRequestData,
            protocol: HttpProtocolVersion,
            reused: Boolean,
        ) {
            add("connectionAcquired")
            synchronizedAdd { acquired += protocol to reused }
        }

        override fun raceEnded(
            request: HttpRequestData,
            winner: HttpProtocolVersion,
            headStart: kotlin.time.Duration,
            h3Failure: Throwable?,
        ) {
            synchronizedAdd { raceWinners += winner }
        }

        override fun retry(
            request: HttpRequestData,
            attempt: Int,
            cause: Throwable,
        ) {
            synchronizedAdd { retries += cause }
        }

        private fun synchronizedAdd(block: () -> Unit) = lock.withLock { block() }
    }
}
