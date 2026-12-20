// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.call.body
import io.ktor.client.engine.HttpClientEngineCapability
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.network.sockets.SocketTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.plugins.sse.SSE
import io.ktor.client.plugins.sse.SSECapability
import io.ktor.client.plugins.sse.sse
import io.ktor.client.plugins.websocket.WebSocketCapability
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.install
import io.ktor.server.request.receiveChannel
import io.ktor.server.request.receiveText
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.options
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.sse.ServerSentEvent
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.SpkiSha256
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import io.ktor.server.sse.SSE as ServerSSE
import io.ktor.server.sse.sse as serverSse
import io.ktor.server.websocket.WebSockets as ServerWebSockets
import io.ktor.server.websocket.webSocket as serverWebSocket

@OptIn(ExperimentalAtomicApi::class)
class ClientH1Test {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Android's Network Security Configuration (`cleartextTrafficPermitted`) refuses `http://` before any connection, as OkHttp does. */
    @Test fun cleartextThePolicyRefusesNeverConnects() =
        clientTest {
            var served = 0
            val (server, port) = testServer(plain = true) { routing { get("/") { call.respondText("ok").also { served++ } } } }
            try {
                testClient().use { client ->
                    val engine = client.engine as KuicksilverEngine
                    engine.h1.cleartextPermitted = { host -> host != "127.0.0.1" }
                    val e = kotlin.test.assertFailsWith<kotlinx.io.IOException> { client.get("http://127.0.0.1:$port/") }
                    assertEquals("CLEARTEXT communication to 127.0.0.1 not permitted by network security policy", e.message)
                    assertEquals(0, served)
                    engine.h1.cleartextPermitted = { true }
                    assertEquals("ok", client.get("http://127.0.0.1:$port/").bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The policy is asked about the address a numeric host names (`127.1` is `127.0.0.1`), as it matches strings: a rule
     * for an address holds for every spelling of it, both ways.
     */
    @Test fun cleartextThePolicyIsAskedAboutTheAddressANumericHostNames() =
        clientTest {
            val served = AtomicInt(0)
            val (server, port) =
                testServer(plain = true) {
                    routing {
                        get("/") {
                            // counted before the response: the client reads the body while this handler still runs
                            served.incrementAndFetch()
                            call.respondText("ok")
                        }
                    }
                }
            try {
                testClient(engine = { proxies { resolver = ProxyResolvers.None } }).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val asked = mutableListOf<String>()
                    engine.h1.cleartextPermitted = { host ->
                        asked += host
                        host == "127.0.0.1"
                    }
                    assertEquals("ok", client.get("http://127.1:$port/").bodyAsText())
                    assertEquals("ok", client.get("http://2130706433:$port/").bodyAsText())
                    assertEquals(listOf("127.0.0.1", "127.0.0.1"), asked)
                    engine.h1.cleartextPermitted = { host -> host != "127.0.0.1" }
                    val e = assertFailsWith<kotlinx.io.IOException> { client.get("http://127.1:$port/") }
                    assertEquals("CLEARTEXT communication to 127.0.0.1 not permitted by network security policy", e.message)
                    assertEquals(2, served.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The policy is asked about an IPv6 literal in RFC 5952's text, so a rule for `::1` holds for every spelling of it. */
    @Test fun negative_aRuleForAnIpv6AddressHoldsForEverySpellingOfIt() =
        clientTest {
            testClient(engine = { proxies { resolver = ProxyResolvers.None } }).use { client ->
                val engine = client.engine as KuicksilverEngine
                val asked = mutableListOf<String>()
                engine.h1.cleartextPermitted = { host ->
                    asked += host
                    host != "::1"
                }
                for (url in listOf("http://[0:0:0:0:0:0:0:1]:1/", "http://[0000::0001]:1/", "http://[::1]:1/")) {
                    val e = assertFailsWith<kotlinx.io.IOException> { client.get(url) }
                    assertEquals("CLEARTEXT communication to ::1 not permitted by network security policy", e.message, url)
                }
                assertEquals(listOf("::1", "::1", "::1"), asked)
            }
        }

    /**
     * The connection to an IPv4-mapped literal goes to the IPv4 address, so a rule for that address holds for it: the
     * policy is asked about the dotted quad, never about `::ffff:127.0.0.1`.
     */
    @Test fun negative_aRuleForAnIpv4AddressHoldsForItsMappedLiteral() =
        clientTest {
            var served = 0
            val (server, port) = testServer(plain = true) { routing { get("/") { call.respondText("ok").also { served++ } } } }
            try {
                testClient(engine = { proxies { resolver = ProxyResolvers.None } }).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val asked = mutableListOf<String>()
                    engine.h1.cleartextPermitted = { host ->
                        asked += host
                        host != "127.0.0.1"
                    }
                    val e = assertFailsWith<kotlinx.io.IOException> { client.get("http://[::ffff:127.0.0.1]:$port/") }
                    assertEquals("CLEARTEXT communication to 127.0.0.1 not permitted by network security policy", e.message)
                    assertEquals(listOf("127.0.0.1"), asked)
                    assertEquals(0, served)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A name in Unicode is refused before the policy is asked: the engine does not map it to the A-label the rules name. */
    @Test fun negative_aNonAsciiHostIsRefusedBeforeThePolicyIsAsked() =
        clientTest {
            testClient(engine = { proxies { resolver = ProxyResolvers.None } }).use { client ->
                val engine = client.engine as KuicksilverEngine
                var asked = 0
                engine.h1.cleartextPermitted = {
                    asked++
                    true
                }
                val e = assertFailsWith<kotlinx.io.IOException> { client.get("http://b\u00fccher.test:1/") }
                assertTrue(generateSequence<Throwable>(e) { it.cause }.any { "A-label" in it.message.orEmpty() }, "$e")
                assertEquals(0, asked)
            }
        }

    /**
     * A numeric host that platforms read differently is refused as no host before the policy is asked, so a policy that
     * refuses cleartext (Android's default) does not hide that refusal.
     */
    @Test fun negative_anAmbiguousNumericHostIsRefusedBeforeThePolicyIsAsked() =
        clientTest {
            testClient(engine = { proxies { resolver = ProxyResolvers.None } }).use { client ->
                val engine = client.engine as KuicksilverEngine
                var asked = 0
                engine.h1.cleartextPermitted = {
                    asked++
                    false
                }
                val e = assertFailsWith<kotlinx.io.IOException> { client.get("http://010.0.0.1:1/") }
                assertTrue(
                    generateSequence<Throwable>(e) { it.cause }.any { "neither a host name" in it.message.orEmpty() },
                    "$e",
                )
                assertEquals(0, asked)
            }
        }

    @Test fun getHttps() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient().use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals("ok", r.bodyAsText())
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun plainHttp() =
        clientTest {
            val (server, port) = testServer(plain = true) { routing { get("/") { call.respondText("plain") } } }
            try {
                testClient().use { c ->
                    assertEquals("plain", c.get("http://127.0.0.1:$port/").bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Cleartext HTTP/1.1 to an IPv6 literal on every platform, Windows Native included. */
    @Test fun plainHttpToIpv6Literal() =
        clientTest {
            val (server, port) =
                runCatching { testServer(plain = true, host = "::1") { routing { get("/") { call.respondText("v6") } } } }
                    .getOrElse {
                        println("plainHttpToIpv6Literal skipped: needs an IPv6 loopback ($it)")
                        return@clientTest
                    }
            try {
                testClient().use { c -> assertEquals("v6", c.get("http://[::1]:$port/").bodyAsText()) }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The client connects to the address in the URL and nowhere else: a request to `[::ffff:127.0.0.1]` (where the test's
     * own listener closes every connection) does not reach the server on `::1`.
     *
     * The test owns `127.0.0.1` on the port too, with a listener that closes every connection: a port free on `::1` says
     * nothing about `127.0.0.1`, and an unrelated server there (bound to that number after the decoy, which macOS and
     * Linux let through) answered the request and failed the test as if the decoy had.
     */
    @Test fun negative_h1ToIpv6LiteralReachesThatAddressOnly() =
        clientTest {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                // bindTcp binds ::1 itself; ktor-network on Native binds ::1 as the wildcard :: (KTOR-10017)
                runCatching { bindTcp(selector, "::1", 0).close() }.onFailure {
                    println("negative_h1ToIpv6LiteralReachesThatAddressOnly skipped: needs an IPv6 loopback ($it)")
                    return@clientTest
                }
                var decoyServed = 0
                val (v4, decoy, port) =
                    bindOnSamePort(
                        first = { p ->
                            aSocket(selector).tcp().bind("127.0.0.1", p).let { it to (it.localAddress as InetSocketAddress).port }
                        },
                        releaseFirst = { it.close() },
                        second = { p ->
                            testServer(plain = true, host = "::1", port = p) {
                                routing { get("/") { call.respondText("decoy").also { decoyServed++ } } }
                            }
                        },
                        releaseSecond = { runCatching { it.stop(0, 0) } },
                    )
                coroutineScope {
                    val closer = launch { while (true) v4.accept().close() }
                    try {
                        testClient().use { c ->
                            val r = runCatching { c.get("http://[::ffff:127.0.0.1]:$port/").bodyAsText() }
                            assertTrue(r.isFailure, "a request to [::ffff:127.0.0.1]:$port was answered: ${r.getOrNull()}")
                            assertEquals(0, decoyServed, "a request to [::ffff:127.0.0.1]:$port reached the server on [::1]")
                        }
                    } finally {
                        closer.cancel()
                        v4.close()
                        decoy.stop(100, 500)
                    }
                }
            } finally {
                selector.close()
            }
        }

    @Test fun postAndChunked() =
        clientTest {
            val (server, port) =
                testServer {
                    routing {
                        post("/echo") {
                            val t = call.receiveText()
                            call.respondBytesWriter {
                                writeStringUtf8(t)
                                flush()
                                writeStringUtf8(t)
                            }
                        }
                    }
                }
            try {
                testClient().use { c ->
                    assertEquals("abcabc", c.post("https://127.0.0.1:$port/echo") { setBody("abc") }.bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * ALPN `http/1.1` is knowledge that the server handles HTTP/1.1 (RFC 9112 section 6.1): over TLS the first request with a
     * body of unknown length goes out chunked at once, without the OPTIONS probe a route without that knowledge gets
     * (ClientH1FramingTest). A regression guard: it passed before the first-contact rule too, and fails if ALPN stops
     * counting as that knowledge.
     */
    @Test fun alpnHttp11AllowsChunkedOnFirstContact() =
        clientTest {
            var probes = 0
            val (server, port) =
                testServer {
                    routing {
                        options("/") {
                            probes++
                            call.respondText("")
                        }
                        post("/") {
                            val te = call.request.headers["Transfer-Encoding"]
                            call.respondText("${call.receiveText()} $te")
                        }
                    }
                }
            try {
                testClient().use { c ->
                    val body =
                        object : io.ktor.http.content.OutgoingContent.WriteChannelContent() {
                            override suspend fun writeTo(channel: io.ktor.utils.io.ByteWriteChannel) {
                                channel.writeStringUtf8("abc")
                            }
                        }
                    assertEquals("abc chunked", c.post("https://127.0.0.1:$port/") { setBody(body) }.bodyAsText())
                }
                assertEquals(0, probes)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun keepAliveReusesConnection() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("${call.request.local.remotePort}") } } }
            try {
                testClient().use { c ->
                    val a = c.get("https://127.0.0.1:$port/").bodyAsText()
                    val b = c.get("https://127.0.0.1:$port/").bodyAsText()
                    assertEquals(a, b)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * HTTP/3 needs `https` (RFC 9114 section 3.1), so `H3Only` fails an `http://` request instead of sending it over
     * cleartext HTTP/1.1, which it did before (the mode promises HTTP/3 or a reported failure, never TCP).
     */
    @Test fun negative_h3OnlyRefusesHttpUrls() =
        clientTest {
            testClient(Http3Discovery.H3Only).use { c ->
                val e = assertFailsWith<UnsupportedOperationException> { c.get("http://127.0.0.1:1/") }
                assertTrue(e.message!!.contains("https"), e.message)
            }
        }

    @Test fun socketTimeoutMapsToKtor() =
        clientTest {
            val log = CapturedLog()
            val cancelled = CompletableDeferred<Throwable>()
            val (server, port) =
                testServer(log = log) {
                    routing {
                        get("/") {
                            try {
                                delay(3_000)
                            } catch (e: kotlinx.coroutines.CancellationException) {
                                cancelled.complete(e)
                                throw e
                            }
                            call.respondText("late")
                        }
                    }
                }
            try {
                testClient(block = { install(HttpTimeout) { socketTimeoutMillis = 300 } }).use { c ->
                    assertFailsWith<SocketTimeoutException> { c.get("https://127.0.0.1:$port/") }
                }
            } finally {
                server.stop(100, 500)
            }
            // the abandoned handler is cancelled by the stop: a cancellation, never an unhandled server error (it was one,
            // with its stack trace, until the engine's call phase ended a cancelled call quietly)
            withTimeout(10.seconds) { cancelled.await() }
            assertEquals(emptyList(), log.lines, "the server logs no warning or error for the cancelled handler")
        }

    /** Found by the vendored contract (HttpTimeoutTest.testSocketTimeoutRead): the socket timeout covers body reads too. */
    @Test fun socketTimeoutCoversTheBody() =
        clientTest {
            val (server, port) =
                testServer {
                    routing {
                        get("/") {
                            call.respondBytesWriter {
                                writeStringUtf8("a")
                                flush()
                                delay(3_000)
                                writeStringUtf8("b")
                            }
                        }
                    }
                }
            try {
                testClient(block = { install(HttpTimeout) { socketTimeoutMillis = 300 } }).use { c ->
                    assertFailsWith<kotlinx.io.IOException> { c.get("https://127.0.0.1:$port/").bodyAsText() }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Found by the vendored server suite (testFlushingHeaders): the response is read while the request body still streams. */
    @Test fun responseHeadersBeforeTheRequestBodyEnds() =
        clientTest {
            val (server, port) =
                testServer(plain = true) {
                    routing {
                        post("/echo") {
                            val ch = call.receiveChannel()
                            call.respond(
                                object : io.ktor.http.content.OutgoingContent.ReadChannelContent() {
                                    override val contentLength: Long = 5

                                    override fun readFrom() = ch
                                },
                            )
                        }
                    }
                }
            try {
                testClient().use { c ->
                    val body =
                        io.ktor.utils.io
                            .ByteChannel(true)
                    c.preparePost("http://127.0.0.1:$port/echo") { setBody(body) }.execute { r ->
                        assertEquals(200, r.status.value) // before the body is complete
                        body.writeStringUtf8("hello")
                        body.flushAndClose()
                        assertEquals("hello", r.bodyAsText())
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A connection that is not made within the request's connect timeout (`HttpTimeout`, shorter than the engine's) fails
     * the call with Ktor's [ConnectTimeoutException]. The connect step that never completes is the TCP connect's address
     * lookup, held by the test, not an address assumed to drop SYNs: such an address (10.255.255.1 before) answers where a
     * VPN or another route reaches it, and the call then got no timeout at all. The host is a name: an address literal is
     * never looked up (Happy Eyeballs connects to it at once).
     */
    @Test fun connectTimeoutMapsToKtor() =
        clientTest {
            val entered = CompletableDeferred<Unit>()
            val cancelled = CompletableDeferred<Unit>()
            testClient(
                engine = {
                    connectTimeout = 60.seconds
                    resolverForTest = { _, _ ->
                        entered.complete(Unit)
                        try {
                            awaitCancellation()
                        } finally {
                            cancelled.complete(Unit)
                        }
                    }
                },
                block = { install(HttpTimeout) { connectTimeoutMillis = 300 } },
            ).use { c ->
                val started = TimeSource.Monotonic.markNow()
                assertFailsWith<ConnectTimeoutException> { c.get("https://connect-timeout.test:443/") }
                val took = started.elapsedNow()
                assertTrue(entered.isCompleted, "the call failed before it started connecting")
                assertTrue(cancelled.isCompleted, "the timed-out connect step was not cancelled")
                // the request's 300 ms, not the engine's 60 s
                assertTrue(took >= 250.milliseconds && took < 10.seconds, "failed after $took")
            }
        }

    @Test fun wrongPinFails() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val pinned = TrustConfig.Pinned(setOf(SpkiSha256(ByteArray(32))), base = ClientFixtures.trust)
                testClient(engine = { tls { trust = pinned } }).use { c ->
                    val e = assertFailsWith<Throwable> { c.get("https://127.0.0.1:$port/") }
                    assertTrue(generateSequence(e) { it.cause }.any { it is TlsException }, "$e")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun sseOverH1() =
        clientTest {
            val (server, port) =
                testServer {
                    install(ServerSSE)
                    routing {
                        serverSse("/events") {
                            send(ServerSentEvent("hello"))
                            send(ServerSentEvent("world"))
                        }
                    }
                }
            try {
                testClient(block = { install(SSE) }).use { c ->
                    val got = ArrayList<String>()
                    c.sse("https://127.0.0.1:$port/events") { incoming.collect { e -> e.data?.let { got += it } } }
                    assertEquals(listOf("hello", "world"), got)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun webSocketOverH1() =
        clientTest {
            val (server, port) =
                testServer {
                    install(ServerWebSockets)
                    routing {
                        serverWebSocket("/ws") {
                            for (f in incoming) {
                                if (f is Frame.Text) {
                                    send(
                                        Frame.Text("echo:" + f.readText()),
                                    )
                                }
                            }
                        }
                    }
                }
            try {
                testClient(block = { install(WebSockets) }).use { c ->
                    c.webSocket("wss://127.0.0.1:$port/ws") {
                        send(Frame.Text("hi"))
                        assertEquals("echo:hi", (incoming.receive() as Frame.Text).readText())
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A 1xx is not the final response; the real one (and the next keep-alive one) stays in order. */
    @Test fun informationalResponsesAreSkipped() =
        clientTest {
            rawServer(
                "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
                "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond",
            ) { port ->
                testClient().use { c ->
                    val r1 = c.get("http://127.0.0.1:$port/1")
                    assertEquals(200, r1.status.value)
                    assertEquals("first", r1.bodyAsText())
                    assertEquals("second", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
        }

    /** With `Expect: 100-continue`, the interim 100 Continue is skipped as well. */
    @Test fun continueResponseIsSkipped() =
        clientTest {
            rawServer(
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 5\r\n\r\nfirst",
                "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond",
                bodyBytes = listOf(3, 0),
            ) { port ->
                testClient().use { c ->
                    val r1 =
                        c.post("http://127.0.0.1:$port/1") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody("abc")
                        }
                    assertEquals(201, r1.status.value)
                    assertEquals("first", r1.bodyAsText())
                    assertEquals("second", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
        }

    /** Whether request bytes arrive on [input] within [millis] (the client sent the body without waiting). */
    private suspend fun bytesArriveWithin(
        input: ByteReadChannel,
        millis: Long,
    ): Boolean = withTimeoutOrNull(millis) { input.awaitContent() } == true

    /**
     * RFC 9110 section 10.1.1: with `Expect: 100-continue` the body waits for the server; a 417 first sends no body and
     * closes that connection, and the request is repeated once without the expectation, its body then sent at once.
     */
    @Test fun expectContinueFinalStatusFirstSendsNoBody() =
        clientTest {
            var earlyBody: Boolean? = null
            var retryHeaders: List<String>? = null
            var retryBody: String? = null
            var connections = 0
            rawServerPerConnection({ index, input, output ->
                connections++
                if (index == 0) {
                    readHead(input)
                    earlyBody = bytesArriveWithin(input, 300)
                    output.writeStringUtf8("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n")
                } else {
                    val lines = mutableListOf<String>()
                    while (true) {
                        val l = input.readLine(LineEnding.Lenient) ?: break
                        if (l.isEmpty()) break
                        lines += l
                    }
                    retryHeaders = lines
                    retryBody = input.readByteArray(3).decodeToString()
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                }
                input.readLine(LineEnding.Lenient) // until the client closes
            }) { port ->
                testClient().use { c ->
                    val r =
                        c.post("http://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody("abc")
                        }
                    assertEquals(200, r.status.value, "the request repeated without the expectation is answered")
                    assertEquals("ok", r.bodyAsText())
                    assertEquals(false, earlyBody, "the body went out before the server answered")
                    assertEquals(false, retryHeaders!!.any { it.startsWith("Expect:", ignoreCase = true) }, "$retryHeaders")
                    assertEquals("abc", retryBody)
                    assertEquals(2, connections, "the connection that promised a body is not reused")
                }
            }
        }

    /**
     * The repeat after a 417 has the cause it has over HTTP/2 and HTTP/3 in the `retry` event ([ExpectationFailedRepeat],
     * one row of statusRepeatOf's table): before, HTTP/1.1 reported an IllegalStateException of its own, so a listener
     * could not tell this repeat by type. The server answers the head at once (the body still waits for it).
     */
    @Test fun negative_aRepeatAfterA417HasOneCauseOnEveryProtocol() =
        clientTest {
            val causes = mutableListOf<Throwable>()
            rawServerPerConnection({ index, input, output ->
                readHead(input)
                if (index == 0) {
                    output.writeStringUtf8("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n")
                } else {
                    input.readByteArray(3)
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                }
                input.readLine(LineEnding.Lenient) // until the client closes
            }) { port ->
                testClient(engine = {
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun retry(
                                    request: io.ktor.client.request.HttpRequestData,
                                    attempt: Int,
                                    cause: Throwable,
                                ) {
                                    causes += cause
                                }
                            }
                    }
                }).use { c ->
                    val r =
                        c.post("http://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody("abc")
                        }
                    assertEquals(200, r.status.value)
                    assertEquals("ok", r.bodyAsText())
                }
            }
            assertEquals(1, causes.size, "$causes")
            val cause = assertIs<ExpectationFailedRepeat>(causes.single())
            assertEquals(StatusRepeat.Kind.ExpectationFailed, cause.kind)
        }

    /**
     * RFC 9110 section 10.1.1, SHOULD: a 417 that comes after the body went out (here after the server's own 100 Continue;
     * the same after the client's 1 s wait) still has the request repeated without the expectation when the body can be
     * made again, as over HTTP/2 and HTTP/3; on a fresh connection, because the 417's is closed. A streamed body that
     * went out exists once: its 417 is the answer.
     */
    @Test fun negative_a417AfterTheBodyWentOutRepeatsAReplayableBody() =
        clientTest {
            val seen = kotlinx.coroutines.channels.Channel<Triple<Int, Boolean, String>>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            rawServerPerConnection({ index, input, output ->
                while (true) {
                    val head = ArrayList<String>()
                    while (true) {
                        val l = input.readLine(LineEnding.Lenient) ?: break
                        if (l.isEmpty()) break
                        head += l
                    }
                    if (head.isEmpty()) break
                    val expects = head.any { it.startsWith("Expect:", ignoreCase = true) }
                    if (expects) output.writeStringUtf8("HTTP/1.1 100 Continue\r\n\r\n")
                    val body = input.readByteArray(3).decodeToString()
                    seen.send(Triple(index, expects, body))
                    if (expects) {
                        output.writeStringUtf8("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n")
                    } else {
                        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    }
                }
            }) { port ->
                testClient().use { c ->
                    val r =
                        c.post("http://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody("abc")
                        }
                    assertEquals(200, r.status.value, "a replayable body is repeated after a 417 that came after it")
                    assertEquals("ok", r.bodyAsText())
                    assertEquals(Triple(0, true, "abc"), seen.receive())
                    assertEquals(Triple(1, false, "abc"), seen.receive(), "repeated without Expect on a fresh connection")

                    val streamed =
                        c.post("http://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody(ByteReadChannel("abc".encodeToByteArray()))
                        }
                    assertEquals(417, streamed.status.value, "a streamed body that went out cannot go again")
                    assertTrue(seen.receive().second)
                    assertTrue(seen.tryReceive().isFailure, "no repeat of the streamed body")
                }
            }
        }

    /**
     * The 417 the client repeats after is dropped whole (as over HTTP/2 and HTTP/3): its body, here 2 MB, more than the
     * response channel holds, is not left for a reader that never comes, which held the repeat until its timeout, and the
     * first attempt's writer stops rather than sending on into the 417's connection, which ends.
     */
    @Test fun negative_aDropped417WithALargeBodyEndsItsConnectionAndWriter() =
        clientTest {
            for (writer in listOf(false, true)) {
                val heads = kotlinx.coroutines.channels.Channel<String>(kotlinx.coroutines.channels.Channel.UNLIMITED)
                val oldConnectionEnded = CompletableDeferred<Unit>()
                val firstWriterEnded = CompletableDeferred<Unit>()
                var writes = 0
                val body =
                    object : io.ktor.http.content.OutgoingContent.WriteChannelContent() {
                        override suspend fun writeTo(channel: ByteWriteChannel) {
                            if (writes++ == 0) {
                                try {
                                    channel.writeStringUtf8("abc")
                                    channel.flush()
                                    awaitCancellation() // a writer that would go on sending
                                } finally {
                                    firstWriterEnded.complete(Unit)
                                }
                            }
                            channel.writeStringUtf8("abc")
                        }
                    }
                rawServerPerConnection({ _, input, output ->
                    while (true) {
                        val head = ArrayList<String>()
                        while (true) {
                            val l = input.readLine(LineEnding.Lenient) ?: break
                            if (l.isEmpty()) break
                            head += l
                        }
                        if (head.isEmpty()) break
                        heads.send(head[0] + if (head.any { it.startsWith("Expect:", ignoreCase = true) }) " +expect" else "")
                        if (head[0].startsWith("OPTIONS")) {
                            // the engine's first-contact probe of the server's version
                            output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            continue
                        }
                        if (head.any { it.startsWith("Expect:", ignoreCase = true) }) {
                            output.writeStringUtf8("HTTP/1.1 100 Continue\r\n\r\n")
                            // the 417 once the body is going out: its first bytes are here (the writer runs)
                            if (writer) {
                                input.readLine(LineEnding.Lenient) // the chunk size
                                input.readLine(LineEnding.Lenient) // abc
                            } else {
                                input.readByteArray(3)
                            }
                            output.writeStringUtf8("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 2000000\r\n\r\n")
                            coroutineScope {
                                launch { runCatching { repeat(2000) { output.writeFully(ByteArray(1000)) } } }
                                val b = ByteArray(4096)
                                while (runCatching { input.readAvailable(b) }.getOrDefault(-1) >= 0) continue
                                oldConnectionEnded.complete(Unit)
                                coroutineContext.cancelChildren()
                            }
                            break
                        }
                        // the repeat's whole body first (chunked from the writer, its Content-Length otherwise), then the answer
                        if (head.any { it.equals("Transfer-Encoding: chunked", ignoreCase = true) }) {
                            while (input.readLine(LineEnding.Lenient).let { it != null && it != "0" }) continue
                            input.readLine(LineEnding.Lenient)
                        } else {
                            val n =
                                head
                                    .firstOrNull { it.startsWith("Content-Length:", ignoreCase = true) }
                                    ?.substringAfter(':')
                                    ?.trim()
                                    ?.toInt() ?: 0
                            input.readByteArray(n)
                        }
                        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        val b = ByteArray(4096)
                        while (runCatching { input.readAvailable(b) }.getOrDefault(-1) >= 0) continue
                        break
                    }
                }) { port ->
                    testClient().use { c ->
                        val r =
                            c.post("http://127.0.0.1:$port/") {
                                header(HttpHeaders.Expect, "100-continue")
                                if (writer) setBody(body) else setBody("abc")
                            }
                        assertEquals(200, r.status.value, "writer=$writer")
                        val seen = generateSequence { heads.tryReceive().getOrNull() }.toList()
                        assertEquals(1, seen.count { it.endsWith("+expect") }, "one request expected: $seen")
                        assertEquals(1, seen.count { it.startsWith("POST") && !it.endsWith("+expect") }, "one repeat: $seen")
                        assertEquals("ok", r.bodyAsText())
                        withTimeout(10.seconds) { oldConnectionEnded.await() }
                        if (writer) {
                            withTimeout(10.seconds) { firstWriterEnded.await() }
                            assertEquals(2, writes)
                        }
                    }
                }
            }
        }

    /**
     * The 417 drops the expectation for the repeat of that request only (RFC 9110 section 10.1.1): the request a redirect
     * makes of it is a new one, to another resource or server, and expects again: the engine's mark of the 417 lives in
     * the attributes of the request it was given, a copy Ktor makes per send, and so does not reach the redirected one.
     */

    @Test fun aRedirectAfterA417ExpectsAgain() =
        clientTest {
            val heads = kotlinx.coroutines.channels.Channel<List<String>>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            rawServerPerConnection({ _, input, output ->
                while (true) {
                    val head = ArrayList<String>()
                    while (true) {
                        val l = input.readLine(LineEnding.Lenient) ?: break
                        if (l.isEmpty()) break
                        head += l
                    }
                    if (head.isEmpty()) break
                    heads.send(head)
                    val expects = head.any { it.startsWith("Expect:", ignoreCase = true) }
                    when {
                        // the origin does not support expectations; its repeat is redirected
                        head[0].startsWith("POST / ") && expects -> {
                            output.writeStringUtf8("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n")
                            output.flush()
                            break
                        }

                        head[0].startsWith("POST / ") -> {
                            input.readByteArray(3)
                            output.writeStringUtf8("HTTP/1.1 307 Temporary Redirect\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n")
                        }

                        else -> {
                            if (expects) {
                                output.writeStringUtf8("HTTP/1.1 100 Continue\r\n\r\n")
                                output.flush()
                            }
                            input.readByteArray(3)
                            output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        }
                    }
                    output.flush()
                }
            }) { port ->
                testClient(block = { install(io.ktor.client.plugins.HttpRedirect) { checkHttpMethod = false } }).use { c ->
                    val r =
                        c.post("http://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody("abc")
                        }
                    assertEquals(200, r.status.value)
                    assertEquals("ok", r.bodyAsText())
                }
            }
            heads.close()
            val seen = ArrayList<String>()
            for (h in heads) seen += h[0].substringBeforeLast(' ') + " expect=" + h.any { it.startsWith("Expect:", ignoreCase = true) }
            assertEquals(listOf("POST / expect=true", "POST / expect=false", "POST /next expect=true"), seen)
        }

    /**
     * An application's Host field that names another authority than the URL's is not sent (RFC 9112 section 3.2: the
     * Host of a request is its target's authority), and the engine says so once, at Warn: the request goes to the URL's
     * host, not to the virtual host the field names. One that names the same authority is silent.
     */
    @Test fun negative_aDifferingHostFieldIsNotSentAndWarnedOnce() =
        clientTest {
            val hosts = kotlinx.coroutines.channels.Channel<List<String>>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val warnings = kotlin.concurrent.atomics.AtomicReference(emptyList<String>())
            val log =
                object : io.kuicksilver.quic.KuicksilverLogger {
                    override fun isEnabled(level: io.kuicksilver.quic.LogLevel) = level >= io.kuicksilver.quic.LogLevel.Warn

                    override fun log(
                        level: io.kuicksilver.quic.LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        while (true) {
                            val l = warnings.load()
                            if (warnings.compareAndSet(l, l + message)) break
                        }
                    }
                }
            rawServerPerConnection({ _, input, output ->
                while (true) {
                    val head = ArrayList<String>()
                    while (true) {
                        val l = input.readLine(LineEnding.Lenient) ?: break
                        if (l.isEmpty()) break
                        head += l
                    }
                    if (head.isEmpty()) break
                    hosts.send(head.filter { it.startsWith("Host:", ignoreCase = true) })
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    output.flush()
                }
            }) { port ->
                testClient(engine = { observability { logger = log } }).use { c ->
                    val url = "http://127.0.0.1:$port/"
                    assertEquals("ok", c.get(url) { header("Host", "127.0.0.1:$port") }.bodyAsText())
                    assertEquals(listOf("Host: 127.0.0.1:$port"), hosts.receive())
                    assertEquals(emptyList(), warnings.load(), "the same authority is no finding")
                    repeat(2) {
                        assertEquals("ok", c.get(url) { header("Host", "other.example") }.bodyAsText())
                        assertEquals(listOf("Host: 127.0.0.1:$port"), hosts.receive())
                    }
                    val said = warnings.load()
                    assertEquals(1, said.size, "once per client: $said")
                    assertTrue("other.example" in said[0] && "127.0.0.1:$port" in said[0] && "Host" in said[0], said[0])
                }
            }
        }

    /** With `Expect: 100-continue` the body goes out after the server's 100 Continue, not before. */
    @Test fun expectContinueBodyWaitsForContinue() =
        clientTest {
            for (streamed in listOf(false, true)) {
                var earlyBody: Boolean? = null
                var received: String? = null
                rawServer({ input, output ->
                    readHead(input)
                    earlyBody = bytesArriveWithin(input, 300)
                    output.writeStringUtf8("HTTP/1.1 100 Continue\r\n\r\n")
                    received = input.readByteArray(3).decodeToString()
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                }) { port ->
                    testClient().use { c ->
                        val r =
                            c.post("http://127.0.0.1:$port/") {
                                header(HttpHeaders.Expect, "100-continue")
                                header(HttpHeaders.ContentLength, "3")
                                if (streamed) setBody(ByteReadChannel("abc")) else setBody("abc")
                            }
                        assertEquals(200, r.status.value)
                        assertEquals("ok", r.bodyAsText())
                        assertEquals(false, earlyBody, "streamed=$streamed: the body went out before 100 Continue")
                        assertEquals("abc", received)
                    }
                }
            }
        }

    /** A server that ignores `Expect: 100-continue` gets the body after a bounded wait (RFC 9110 section 10.1.1). */
    @Test fun expectContinueBodySentAfterTimeoutWithoutAnswer() =
        clientTest {
            var received: String? = null
            rawServer({ input, output ->
                readHead(input)
                received = input.readByteArray(3).decodeToString()
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            }) { port ->
                testClient().use { c ->
                    val r =
                        c.post("http://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody("abc")
                        }
                    assertEquals("ok", r.bodyAsText())
                    assertEquals("abc", received)
                }
            }
        }

    /** One plain TCP connection driven by [handler]; [block] gets the port. */
    private suspend fun rawServer(
        handler: suspend (input: ByteReadChannel, output: ByteWriteChannel) -> Unit,
        block: suspend (Int) -> Unit,
    ) = rawServerPerConnection({ _, input, output ->
        handler(input, output)
        input.readLine(LineEnding.Lenient) // until the client closes
    }, block)

    /** A pooled connection the server closed is replaced once for an idempotent request (RFC 9110 section 9.2.2). */
    @Test fun staleConnectionRetriedOnceForGet() =
        clientTest {
            var getsSeen = 0
            rawServerPerConnection({ index, input, output ->
                readHead(input)
                getsSeen++
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                if (index == 0) {
                    readHead(input) // the second request arrives on the pooled connection: close without answering
                    getsSeen++
                } else {
                    readHead(input)
                }
            }) { port ->
                testClient().use { c ->
                    assertEquals("ok", c.get("http://127.0.0.1:$port/1").bodyAsText())
                    assertEquals("ok", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
            assertEquals(3, getsSeen, "the second GET went out on the stale connection and once more on a fresh one")
        }

    /**
     * rv-plat13 m-4: a fresh connection the server closed under a GET is no stale pooled connection: no retry, and the
     * call's one repeat of a request that went out (claimSentRepeat) is not spent on it either (the stale retry claims it
     * only once it is sure it is that case).
     */
    @Test fun negative_aFreshConnectionsLossSpendsNoRepeat() =
        clientTest {
            var getsSeen = 0
            rawServerPerConnection({ _, input, _ ->
                readHead(input)
                getsSeen++ // close without answering
            }) { port ->
                val seen = SeenAttributes()
                testClient(engine = { observability { eventListener = seeing(seen) } }).use { c ->
                    assertFailsWith<Throwable> { c.get("http://127.0.0.1:$port/") }
                }
                assertTrue(!checkNotNull(seen.attributes).contains(SentRepeatKey), "the fresh connection's loss spent the call's repeat")
            }
            assertEquals(1, getsSeen, "no retry on a fresh connection")
        }

    /** A POST that failed on a stale pooled connection may have been processed: it is never sent again (RFC 9112 section 9.3.1). */
    @Test fun negative_postNotRetriedOnStaleConnection() =
        clientTest {
            var postsSeen = 0
            rawServerPerConnection({ index, input, output ->
                val first = readHead(input)
                if (first.startsWith("POST")) postsSeen++
                if (index == 0) {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    if (readHead(input).startsWith("POST")) postsSeen++ // the POST on the pooled connection: close without answering
                } else {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    readHead(input)
                }
            }) { port ->
                testClient().use { c ->
                    assertEquals("ok", c.get("http://127.0.0.1:$port/").bodyAsText())
                    assertFailsWith<kotlinx.io.IOException> { c.post("http://127.0.0.1:$port/") { setBody("x") } }
                }
            }
            assertEquals(1, postsSeen, "the POST reached the stale connection only")
        }

    /** Reads a request head; returns its request line ("" at end of stream). */
    private suspend fun readHead(input: ByteReadChannel): String {
        val line = input.readLine(LineEnding.Lenient) ?: return ""
        while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
        return line
    }

    /** A plain TCP listener that runs [handler] once per accepted connection, with the connection's index. */
    private suspend fun rawServerPerConnection(
        handler: suspend (index: Int, input: ByteReadChannel, output: ByteWriteChannel) -> Unit,
        block: suspend (Int) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        try {
            coroutineScope {
                val server =
                    launch {
                        var index = 0
                        while (true) {
                            val s = listener.accept()
                            val i = index++
                            // ATOMIC: a socket accepted as the test stops its server is closed too (a plain launch never starts then)
                            @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
                            launch(start = CoroutineStart.ATOMIC) {
                                s.use { handler(i, it.openReadChannel(), it.openWriteChannel(autoFlush = true)) }
                            }
                        }
                    }
                block((listener.localAddress as InetSocketAddress).port)
                server.cancel()
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    /** One plain TCP connection: per request, reads the head (and [bodyBytes]) and writes the canned [responses] in turn. */
    private suspend fun rawServer(
        vararg responses: String,
        bodyBytes: List<Int> = responses.map { 0 },
        block: suspend (Int) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        try {
            coroutineScope {
                val server =
                    launch {
                        listener.accept().use { s ->
                            val input = s.openReadChannel()
                            val output = s.openWriteChannel(autoFlush = true)
                            responses.forEachIndexed { i, r ->
                                while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
                                if (bodyBytes[i] > 0) input.readByteArray(bodyBytes[i])
                                output.writeStringUtf8(r)
                            }
                            input.readLine(LineEnding.Lenient) // until the client closes
                        }
                    }
                block((listener.localAddress as InetSocketAddress).port)
                server.cancel()
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    /**
     * Happy Eyeballs (RFC 8305): the first address the name resolves to fails and the engine connects to the next one at
     * once, within one connection. The failing address is port 0 of `::1`: no socket can listen there, so the attempt
     * fails on every host whatever else runs on it (without IPv6 it fails as well, with "unreachable").
     */
    @Test fun h1FallsBackToSecondAddress() =
        clientTest {
            val (server, port) = testServer(plain = true) { routing { get("/") { call.respondText("second") } } }
            try {
                val asked = mutableListOf<Pair<String, Int>>()
                var acquired = 0
                testClient(engine = {
                    resolverForTest = { host, p ->
                        asked += host to p
                        listOf(TcpAddress(ByteArray(16).also { it[15] = 1 }, 0), TcpAddress(byteArrayOf(127, 0, 0, 1), p))
                    }
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun connectionAcquired(
                                    request: io.ktor.client.request.HttpRequestData,
                                    protocol: HttpProtocolVersion,
                                    reused: Boolean,
                                ) {
                                    acquired++
                                }
                            }
                    }
                }).use { c ->
                    val r = c.get("http://origin.test:$port/")
                    assertEquals(200, r.status.value)
                    assertEquals("second", r.bodyAsText())
                }
                assertEquals(listOf("origin.test"), asked.map { it.first }) // one lookup, both families from it
                assertEquals(1, acquired)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 8305 section 8: the connection attempt delay is at least the Minimum Connection Attempt Delay ("Recommended to be
     * 100 milliseconds. MUST NOT be less than 10 milliseconds.") and at most the Maximum ("Recommended to be 2 seconds."),
     * or null for one address after another (Duration.INFINITE, the 0.2 spelling of it, is refused).
     */
    @Test fun negative_connectionAttemptDelayOutOfRangeRefused() {
        val bads =
            listOf(
                kotlin.time.Duration.ZERO,
                9.milliseconds,
                10.milliseconds,
                99.milliseconds,
                2001.milliseconds,
                kotlin.time.Duration.INFINITE,
            )
        for (bad in bads) {
            assertFailsWith<IllegalArgumentException>("$bad") { testClient(engine = { network { happyEyeballsDelay = bad } }).close() }
        }
        for (good in listOf(100.milliseconds, 2.seconds, null)) {
            testClient(engine = { network { happyEyeballsDelay = good } }).close()
        }
    }

    @Test fun engineNameAndCapabilities() {
        testClient().use { c ->
            val caps: Set<HttpClientEngineCapability<*>> = c.engine.supportedCapabilities
            assertTrue(HttpTimeoutCapability in caps && WebSocketCapability in caps && SSECapability in caps)
            assertTrue(c.engine.toString().contains("Kuicksilver") || c.engine::class.simpleName == "KuicksilverEngine")
        }
    }

    /**
     * close() lets the calls already made finish, as CIO does: the one in flight and one still queued for the connection
     * limit get their responses, and the pool, sockets and selector close only after them. A request made after the
     * engine's own close() fails with Ktor's ClientEngineClosedException (after HttpClient.close() Ktor's request
     * lifecycle cancels it before any engine runs, the same for every engine).
     */
    @Test fun closeLetsCallsInFlightFinish() =
        clientTest {
            val release = CompletableDeferred<Unit>()
            val (server, port) =
                testServer(plain = true) {
                    routing {
                        get("/slow") {
                            release.await()
                            call.respondText("slow")
                        }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                val client = testClient(engine = { pool { maxConnectionsPerRoute = 1 } })
                val engine = client.engine as KuicksilverEngine
                coroutineScope {
                    val slow = async { client.get("http://127.0.0.1:$port/slow").bodyAsText() }
                    withTimeout(5.seconds) { while (engine.h1.pool.liveCount < 1) delay(10) }
                    val queued = async { runCatching { client.get("http://127.0.0.1:$port/").bodyAsText() } }
                    withTimeout(5.seconds) { while (engine.h1.pool.waiterCount < 1) delay(10) }
                    client.close()
                    delay(200) // the cleanup would have run by now
                    assertTrue(engine.cleanup.isActive, "the cleanup waits for the calls")
                    release.complete(Unit)
                    assertEquals("slow", slow.await())
                    assertEquals("ok", queued.await().getOrThrow(), "a request queued before close() is served")
                    withTimeout(5.seconds) { engine.cleanup.join() }
                }
                val shared = Kuicksilver.create { tls { trust = ClientFixtures.trust } }
                val other = io.ktor.client.HttpClient(shared)
                shared.close()
                assertFailsWith<io.ktor.client.engine.ClientEngineClosedException> { other.get("http://127.0.0.1:$port/") }
                other.close()
            } finally {
                server.stop(100, 500)
            }
        }
}
