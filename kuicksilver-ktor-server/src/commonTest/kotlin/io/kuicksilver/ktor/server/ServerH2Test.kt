// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.engine.connector
import io.ktor.server.request.httpVersion
import io.ktor.server.request.receiveChannel
import io.ktor.server.request.receiveText
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.http2Settings
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.client.neverIndex
import io.kuicksilver.ktor.client.neverIndexedHeaders
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/**
 * HTTP/2 in the server engine (RFC 9113; docs/guide/server.md, "HTTP/2 on the server"): ALPN `h2` on TLS connectors when
 * `http2` is set, Ktor calls per stream, the two-step GOAWAY at a stop, the deadlines, and requests no real client sends,
 * written by hand ([RawH2Client]): each malformed one is a stream error of type PROTOCOL_ERROR (section 8.1.1) and the
 * connection goes on.
 */
class ServerH2Test {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun client() =
        HttpClient(KuicksilverClient) {
            expectSuccess = false
            engine {
                tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                http3 { enabled = false } // the TCP path: HTTP/2 when the server offers it
            }
        }

    private suspend fun h2Server(
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
        module: io.ktor.server.application.Application.() -> Unit,
    ): Pair<Server, Int> =
        tlsServer(
            configure = {
                http3 { enabled = false }
                configure()
            },
            module = module,
        )

    private val protocolError = 0x1L

    @Test fun servesH2WhenOffered() =
        serverTest {
            val opened = Channel<HttpProtocolVersion>(Channel.UNLIMITED)
            val (server, port) =
                h2Server(configure = {
                    observability {
                        eventListener =
                            object : KuicksilverServerEventListener() {
                                override fun connectionOpened(
                                    protocol: HttpProtocolVersion,
                                    remote: InetSocketAddress?,
                                ) {
                                    opened.trySend(protocol)
                                }
                            }
                    }
                }) {
                    routing { get("/") { call.respondText("${call.request.httpVersion} ${call.request.local.scheme}") } }
                }
            try {
                client().use { c ->
                    val r = withTimeout(10.seconds) { c.get("https://127.0.0.1:$port/") }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals("HTTP/2 https", r.bodyAsText())
                }
                assertEquals(HttpProtocolVersion.HTTP_2_0, withTimeout(5.seconds) { opened.receive() })
                RawH2Client.connect(port, listOf("h2", "http/1.1")).use { assertEquals("h2", it.alpn) }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 7541 sections 6.2.3 and 7.1.3: an application that proxies with both engines keeps the never-indexed bit. The
     * client's marked field and its `authorization` reach the server's call as never indexed, a plain field does not; the
     * server's marked response field reaches the client's response so.
     */
    @Test fun neverIndexedFieldsCrossBothEngines() =
        serverTest {
            val (server, port) =
                h2Server {
                    routing {
                        get("/") {
                            call.response.neverIndex("X-Reply")
                            call.response.headers.append("x-reply", "r1")
                            call.response.headers.append("x-open", "o1")
                            call.respondText(call.request.neverIndexedHeaders.joinToString(";") { "${it.first}=${it.second}" })
                        }
                    }
                }
            try {
                client().use { c ->
                    val r =
                        withTimeout(10.seconds) {
                            c.get("https://127.0.0.1:$port/") {
                                neverIndex("X-Secret")
                                header("x-secret", "s1")
                                header("x-plain", "p1")
                                header("authorization", "Bearer t")
                            }
                        }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals("x-secret=s1;authorization=Bearer t", r.bodyAsText())
                    assertEquals(listOf("x-reply" to "r1"), r.neverIndexedHeaders)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun h1ClientStillServed() =
        serverTest {
            val (server, port) = h2Server { routing { get("/") { call.respondText("v=${call.request.httpVersion}") } } }
            try {
                val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(resp.startsWith("HTTP/1.1 200") && resp.endsWith("v=HTTP/1.1"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    /** HTTP/2 is on by default since 0.3.0; `http2 { enabled = false }` keeps the ALPN of a TLS connector at `http/1.1`, as in 0.2. */
    @Test fun disabledOffersOnlyHttp11() =
        serverTest {
            val (server, port) =
                tlsServer(configure = {
                    http3 { enabled = false }
                    http2 { enabled = false }
                }) { routing { get("/") { call.respondText("ok") } } }
            try {
                RawH2Client.connect(port, listOf("h2", "http/1.1")).use { assertEquals("http/1.1", it.alpn) }
                client().use { c ->
                    assertEquals(HttpProtocolVersion.HTTP_1_1, withTimeout(10.seconds) { c.get("https://127.0.0.1:$port/") }.version)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun routingParametersHeadersBodyRoundTrip() =
        serverTest {
            val (server, port) =
                h2Server {
                    routing {
                        post("/echo/{name}") {
                            val body = call.receiveText()
                            call.response.headers.append("X-Name", call.parameters["name"]!!)
                            call.respondText("${call.request.queryParameters["q"]}|${call.request.headers["X-In"]}|$body")
                        }
                    }
                }
            try {
                client().use { c ->
                    val r =
                        withTimeout(10.seconds) {
                            c.post("https://127.0.0.1:$port/echo/kq?q=1") {
                                header("X-In", "in")
                                setBody("hello")
                            }
                        }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals("kq", r.headers["X-Name"])
                    assertEquals("1|in|hello", r.bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** An upload far larger than the server's windows goes through: credit follows the handler's reading (section 5.2). */
    @Test fun largeUploadThroughSmallWindows() =
        serverTest {
            val size = 8 shl 20
            val (server, port) =
                h2Server(configure = {
                    http2 {
                        settings {
                            initialStreamWindow = 65_536
                            maxStreamWindow = 65_536
                            initialConnectionWindow = 65_536
                            maxConnectionWindow = 65_536
                        }
                    }
                }) {
                    routing {
                        post("/") {
                            val ch = call.receiveChannel()
                            val buf = ByteArray(8192)
                            var n = 0L
                            var sum = 0L
                            while (true) {
                                val k = ch.readAvailable(buf, 0, buf.size)
                                if (k < 0) break
                                n += k
                                for (i in 0 until k) sum += buf[i]
                            }
                            call.respondText("$n $sum")
                        }
                    }
                }
            try {
                val payload = ByteArray(size) { (it % 251).toByte() }
                client().use { c ->
                    val r = withTimeout(30.seconds) { c.post("https://127.0.0.1:$port/") { setBody(payload) } }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals("$size ${payload.sumOf { it.toLong() }}", r.bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Without `:authority` (allowed for a scheme without a mandatory authority, RFC 9113 section 8.3.1) `serverHost` is the
     * local address as an authority writes it: an IPv6 literal in brackets (RFC 3986 section 3.2.2).
     */
    @Test fun serverHostWithoutAuthorityIsBracketedIpv6() =
        serverTest {
            // the host is asked, not the server: its start failing is this test's failure
            if (!ipv6LoopbackAvailable()) {
                return@serverTest io.kuicksilver.ktor.server.contract
                    .skipTest("needs an IPv6 loopback")
            }
            val (server, port) =
                h2TlsServer(connector = { host = "::1" }) {
                    routing {
                        get("/") {
                            val l = call.request.local
                            call.respondText("${l.serverHost}|${l.localHost}|${l.remoteHost}")
                        }
                    }
                }
            try {
                RawH2Client.connect(port, host = "::1").use { raw ->
                    raw.preface()
                    raw.headers(1, listOf(":method" to "GET", ":scheme" to "foo", ":path" to "/"))
                    val frames = ArrayList<RawFrame>()
                    assertNotNull(
                        raw.await { f ->
                            if (f.stream == 1) frames += f
                            f.stream == 1 && (f.endStream || f.type == RawFrame.RST_STREAM)
                        },
                    )
                    assertEquals(RawFrame.HEADERS, frames.first().type, "$frames")
                    val body = frames.filter { it.type == RawFrame.DATA }.fold(ByteArray(0)) { a, f -> a + f.payload }
                    assertEquals("[::1]|::1|::1", body.decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun largeResponseAndHead() =
        serverTest {
            val content = ByteArray(1 shl 20) { (it % 7).toByte() }
            val (server, port) = h2Server { routing { get("/big") { call.respondBytes(content) } } }
            try {
                client().use { c ->
                    val r = withTimeout(20.seconds) { c.get("https://127.0.0.1:$port/big") }
                    assertContentEquals(content, r.bodyAsBytes())
                }
                // HEAD (RFC 9110 section 9.3.2): the fields a GET would have, no content (a DATA frame would make it malformed)
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get("/big").map { if (it.first == ":method") ":method" to "HEAD" else it })
                    val h = assertNotNull(raw.await { it.stream == 1 })
                    assertEquals(RawFrame.HEADERS, h.type)
                    assertTrue(h.endStream, "a HEAD response ends with its HEADERS")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 7838 section 3: "When using HTTP/2 ([RFC7540]), servers SHOULD instead send an ALTSVC frame (Section 4). A single
     * ALTSVC frame can be sent for a connection; a new frame is not needed for every request. Note that, despite this
     * recommendation, Alt-Svc header fields remain valid in responses delivered over HTTP/2." The engine's value goes out
     * as an ALTSVC frame on the first request stream of each origin (an empty Origin: the stream's origin), ahead of the
     * response's HEADERS, and stays a field on every response for clients that read only the header; an application's own
     * `Alt-Svc` field stays as it set it. Before, no frame was ever sent.
     */
    @Test fun negative_altSvcGoesOutAsAnAltSvcFrameOnH2() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") { call.respondText("ok") }
                        get("/own") {
                            call.response.headers.append("Alt-Svc", "h3=\":1\"")
                            call.respondText("own")
                        }
                    }
                }
            try {
                client().use { c ->
                    val r = withTimeout(10.seconds) { c.get("https://127.0.0.1:$port/") }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals("h3=\":$port\"; ma=86400", r.headers["Alt-Svc"], "the field stays for header-only clients")
                    assertEquals("h3=\":1\"", withTimeout(10.seconds) { c.get("https://127.0.0.1:$port/own") }.headers["Alt-Svc"])
                }
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    val first = ArrayList<RawFrame>()
                    raw.await {
                        first += it
                        it.type == RawFrame.HEADERS && it.stream == 1
                    }
                    val alt = first.filter { it.type == 0xa }
                    assertEquals(listOf(1), alt.map { it.stream }, "$first")
                    assertEquals(0, alt.single().flags)
                    val payload = alt.single().payload
                    assertEquals(0, (payload[0].toInt() shl 8) or payload[1].toInt(), "Origin-Len 0: the stream's origin")
                    assertEquals("h3=\":$port\"; ma=86400", payload.copyOfRange(2, payload.size).decodeToString())
                    raw.headers(3, RawH2Client.get())
                    val second = ArrayList<RawFrame>()
                    raw.await {
                        second += it
                        it.type == RawFrame.HEADERS && it.stream == 3
                    }
                    assertTrue(second.none { it.type == 0xa }, "one frame per connection and origin: $second")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9113 section 6.8: a stop sends GOAWAY with 2^31-1 and a PING, then (once the PING is answered) GOAWAY with the
     * last stream taken. The request in flight completes; a stream opened after the second GOAWAY gets no answer, and the
     * connection closes when the first is done. The server's wait for the client's close_notify is stretched to 30 s (3 s
     * otherwise) and the grace period is 30 s, so a stop that returns within 10 s after the client closed took its
     * close_notify, by 20 s either way.
     */
    @Test fun gracefulStopTwoPhaseGoAway() =
        serverTest {
            val release = CompletableDeferred<Unit>()
            val started = CompletableDeferred<Unit>()
            val (server, port) =
                h2Server(configure = { tlsCloseTimeoutForTest = 30.seconds }) {
                    routing {
                        get("/") {
                            started.complete(Unit)
                            release.await()
                            call.respondText("done")
                        }
                    }
                }
            RawH2Client.connect(port).use { raw ->
                coroutineScope {
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    withTimeout(10.seconds) { started.await() }
                    val stop = async { server.stopSuspend(30_000, 40_000) }
                    val first = assertNotNull(raw.await { it.type == RawFrame.GOAWAY })
                    assertEquals(Int.MAX_VALUE, first.lastStreamId)
                    assertEquals(0L, first.errorCode)
                    val ping = assertNotNull(raw.await { it.type == RawFrame.PING && it.flags and 1 == 0 })
                    raw.write(RawH2Client.frame(RawFrame.PING, 1, 0, ping.payload))
                    val second = assertNotNull(raw.await { it.type == RawFrame.GOAWAY })
                    assertEquals(1, second.lastStreamId)
                    raw.headers(3, RawH2Client.get()) // after the GOAWAY: not processed
                    release.complete(Unit)
                    val rest = raw.readToEnd()
                    assertTrue(rest.any { it.stream == 1 && it.type == RawFrame.DATA && it.endStream }, "$rest")
                    assertTrue(rest.none { it.stream == 3 }, "$rest")
                    // the client closes, as a real one does after GOAWAY and the end of the stream: its close_notify ends
                    // the server's TLS close at once (without it the server waits for it, 30 s here, as on HTTP/1.1)
                    raw.close()
                    val t =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    withTimeout(40.seconds) { stop.await() }
                    assertTrue(t.elapsedNow() < 10.seconds, "the stop waited ${t.elapsedNow()} after the client closed")
                }
            }
        }

    /**
     * RFC 9110 section 10.1.1 over HTTP/2: the interim 100 goes out as the handler starts, before the client
     * sends it; then the final response.
     */
    @Test fun expectContinueGetsAnInterim100() =
        serverTest {
            val (server, port) = h2Server { routing { post("/") { call.respondText(call.receiveText()) } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                    raw.headers(1, post + ("expect" to "100-continue") + ("content-length" to "2"), endStream = false)
                    val interim = assertNotNull(raw.await { it.stream == 1 })
                    assertEquals(RawFrame.HEADERS, interim.type)
                    assertTrue(!interim.endStream, "an interim response never ends the stream")
                    raw.data(1, "hi".encodeToByteArray(), endStream = true)
                    val final = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    assertEquals(0x88.toByte(), final.payload[0], ":status 200 (static index 8)")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9110 section 10.1.1: a request without content, its END_STREAM on the head, has nothing a 100 could ask for. */
    @Test fun negative_expectContinueWithoutContentGetsNo100() =
        serverTest {
            val (server, port) = h2Server { routing { post("/") { call.respondText(call.receiveText()) } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                    raw.headers(1, post + ("expect" to "100-continue"), endStream = true)
                    val first = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    assertEquals(0x88.toByte(), first.payload[0], ":status 200 (static index 8)")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9110 section 10.1.1: "an immediate 100 (Continue) response" when the head determines no final status: it goes out
     * as the handler starts, while the handler still waits before it reads or answers. Before, it went out only when the
     * handler first read the body.
     */
    @Test fun expectContinueGets100BeforeTheHandlerReads() =
        serverTest {
            val answer = CompletableDeferred<Unit>()
            val (server, port) =
                h2Server {
                    routing {
                        post("/") {
                            answer.await()
                            call.respondText("no", status = HttpStatusCode.Forbidden)
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                    raw.headers(1, post + ("expect" to "100-continue") + ("content-length" to "2"), endStream = false)
                    val interim = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    assertTrue(!interim.endStream && !answer.isCompleted, "the interim 100 before the handler answered")
                    raw.data(1, "hi".encodeToByteArray(), endStream = true)
                    answer.complete(Unit)
                    val final = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    assertTrue(final.payload.isNotEmpty())
                }
            } finally {
                answer.complete(Unit)
                server.stop(100, 500)
            }
        }

    /**
     * A field section above our SETTINGS_MAX_HEADER_LIST_SIZE is answered 431 (RFC 9113 section 8.2, RFC 6585 section 5)
     * without reaching the application; a CONNECT is answered 501 (no tunnels). Both end with their HEADERS, no reset.
     */
    @Test fun negative_oversizedFieldSectionAndConnectAreAnswered() =
        serverTest {
            val handled = Channel<String>(Channel.UNLIMITED)
            val (server, port) =
                h2Server(configure = {
                    http2 { settings { maxFieldSectionSize = 1024 } }
                }) {
                    // every call of any method, before a route is looked for
                    intercept(ApplicationCallPipeline.Setup) {
                        handled.trySend("${context.request.local.method.value} ${context.request.local.uri}")
                    }
                    routing { get("/{...}") { call.respondText("ok") } }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    // above 1024 decoded, within the 2048 compressed bytes buffered for a block (beyond those: a connection error)
                    raw.headers(1, RawH2Client.get() + ("x-big" to "a".repeat(1500)))
                    val big = assertNotNull(raw.await { it.stream == 1 })
                    assertEquals(RawFrame.HEADERS, big.type)
                    assertEquals(431, big.status)
                    assertTrue(big.endStream)
                    raw.headers(3, listOf(":method" to "CONNECT", ":authority" to "example.test:443"), endStream = false)
                    val connect = assertNotNull(raw.await { it.stream == 3 && it.type != RawFrame.WINDOW_UPDATE })
                    assertEquals(RawFrame.HEADERS, connect.type)
                    assertEquals(501, connect.status)
                    assertTrue(connect.endStream)
                    // a request that does reach the application is seen, and is the first one
                    raw.headers(5, RawH2Client.get("/after"))
                    val after = assertNotNull(raw.await { it.stream == 5 && it.type == RawFrame.HEADERS })
                    assertEquals(200, after.status)
                    assertEquals("GET /after", handled.tryReceive().getOrNull(), "neither reached the application")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9113 section 3.2: no h2c on a plain connector, `http2` or not: its preface (`PRI * HTTP/2.0`) is an HTTP/1.1
     * request line of version 2.0, which the server refuses with 505 and closes, as before.
     */
    @Test fun negative_h2cPrefaceOnPlainConnectorRejected() =
        serverTest {
            val server =
                kuicksilverServer(null, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) { routing { get("/") { call.respondText("ok") } } }
            server.startSuspend(wait = false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val resp = rawHttp(port, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", tls = null)
                assertTrue(resp.startsWith("HTTP/1.1 505 "), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A stopping server reads no further request: a TLS h2 connection still sending its preface gets GOAWAY (last stream 0)
     * and the close at once, instead of holding the stop for the request-head deadline (60 s here).
     */
    @Test fun negative_aStopDoesNotWaitForAPrefaceInProgress() =
        serverTest {
            val (server, port) =
                h2Server(configure = { requestHeaderTimeout = 60.seconds }) { routing { get("/") { call.respondText("ok") } } }
            RawH2Client.connect(port).use { raw ->
                raw.write("PRI * HTTP/2.0\r\n".encodeToByteArray())
                withTimeout(10.seconds) {
                    server.engine.h2Live.count
                        .first { it == 1 }
                }
                val t =
                    kotlin.time.TimeSource.Monotonic
                        .markNow()
                server.stopSuspend(10_000, 15_000)
                assertTrue(t.elapsedNow() < 5.seconds, "the stop waited ${t.elapsedNow()}")
            }
        }

    @Test fun negative_headerBlockSlowerThanTimeoutCloses() =
        serverTest {
            val (server, port) =
                h2Server(
                    configure = { requestHeaderTimeout = 1.seconds },
                ) { routing { get("/") { call.respondText("ok") } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    // the server's SETTINGS first: its acknowledgement must not land inside the field block (section 6.10)
                    assertNotNull(raw.await { it.type == RawFrame.SETTINGS && it.flags == 0 })
                    raw.headers(1, RawH2Client.get(), endHeaders = false) // no CONTINUATION ever follows
                    val frames = raw.readToEnd(within = 15.seconds)
                    val goAway = assertNotNull(frames.lastOrNull { it.type == RawFrame.GOAWAY }, "$frames")
                    assertEquals(0xbL, goAway.errorCode) // ENHANCE_YOUR_CALM
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun negative_prefaceSlowerThanTimeoutCloses() =
        serverTest {
            val (server, port) =
                h2Server(
                    configure = { requestHeaderTimeout = 1.seconds },
                ) { routing { get("/") { call.respondText("ok") } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    // the TLS handshake agreed on h2, then nothing: within the request-head deadline the server sends GOAWAY
                    // (RFC 9113 section 9.1; no stream taken) and closes
                    val frames = raw.readToEnd(within = 15.seconds)
                    val goAway = assertNotNull(frames.lastOrNull { it.type == RawFrame.GOAWAY }, "$frames")
                    assertEquals(0, goAway.lastStreamId)
                    assertEquals(0L, goAway.errorCode)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A client's RST_STREAM cancels the handler (the request is no longer wanted, RFC 9113 section 8.1). */
    @Test fun streamCancelStopsHandler() =
        serverTest {
            val started = CompletableDeferred<Unit>()
            val cancelled = CompletableDeferred<Throwable>()
            val (server, port) =
                h2Server {
                    routing {
                        get("/") {
                            started.complete(Unit)
                            try {
                                awaitCancellation()
                            } catch (e: Throwable) {
                                cancelled.complete(e)
                                throw e
                            }
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    withTimeout(10.seconds) { started.await() }
                    raw.rstStream(1, 0x8) // CANCEL
                    withTimeout(10.seconds) { cancelled.await() }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Each request is sent on its own stream of one connection; each must be reset with protocolError, then a GET works. */
    private suspend fun assertMalformed(vararg cases: Pair<String, suspend RawH2Client.(Int) -> Unit>) {
        val handled = Channel<String>(Channel.UNLIMITED)
        val (server, port) =
            h2Server {
                routing {
                    get("/{...}") {
                        handled.trySend(call.request.local.uri)
                        call.respondText("ok")
                    }
                    post("/{...}") {
                        handled.trySend(call.request.local.uri)
                        runCatching { call.receiveText() }
                        call.respondText("ok")
                    }
                }
            }
        try {
            RawH2Client.connect(port).use { raw ->
                raw.preface()
                var id = 1
                for ((what, send) in cases) {
                    raw.send(id)
                    val f = assertNotNull(raw.await { it.stream == id && it.type == RawFrame.RST_STREAM }, what)
                    assertEquals(protocolError, f.errorCode, what)
                    id += 2
                }
                raw.headers(id, RawH2Client.get("/fine"))
                val ok = assertNotNull(raw.await { it.stream == id && it.type == RawFrame.HEADERS }, "the connection goes on")
                assertEquals(0x88.toByte(), ok.payload[0], ":status 200 (static index 8)")
            }
        } finally {
            server.stop(100, 500)
        }
    }

    private fun fields(vararg extra: Pair<String, String>) = RawH2Client.get("/x") + extra.toList()

    /** RFC 9113 section 8.2: field names are lowercase; section 8.2.2: no connection-specific fields, `te` only `trailers`. */
    @Test fun negative_fieldRulesOfSection82() =
        serverTest {
            assertMalformed(
                "uppercase name" to { headers(it, fields("X-Upper" to "1")) },
                "connection" to { headers(it, fields("connection" to "keep-alive")) },
                "keep-alive" to { headers(it, fields("keep-alive" to "5")) },
                "proxy-connection" to { headers(it, fields("proxy-connection" to "close")) },
                "transfer-encoding" to { headers(it, fields("transfer-encoding" to "chunked")) },
                "upgrade" to { headers(it, fields("upgrade" to "websocket")) },
                "te other than trailers" to { headers(it, fields("te" to "gzip")) },
                "CR in a value" to { headers(it, fields("x-a" to "a\rb")) },
                "space in a name" to { headers(it, fields("x a" to "1")) },
            )
        }

    /** RFC 9113 section 8.3.1: request pseudo-header fields. */
    @Test fun negative_pseudoHeaderRulesOfSection83() =
        serverTest {
            val get = RawH2Client.get("/x")
            assertMalformed(
                "pseudo after regular" to { headers(it, listOf("x-a" to "1") + get) },
                "unknown pseudo" to { headers(it, get + (":foo" to "bar")) },
                "response pseudo in a request" to { headers(it, get + (":status" to "200")) },
                "duplicate :path" to { headers(it, get + (":path" to "/y")) },
                "no :method" to { headers(it, get.filter { f -> f.first != ":method" }) },
                "no :scheme" to { headers(it, get.filter { f -> f.first != ":scheme" }) },
                "no :path" to { headers(it, get.filter { f -> f.first != ":path" }) },
                "empty :path" to { headers(it, get.map { f -> if (f.first == ":path") ":path" to "" else f }) },
                "host differs from :authority" to { headers(it, get + ("host" to "other.test")) },
                "userinfo in :authority" to {
                    headers(
                        it,
                        get.map { f ->
                            if (f.first ==
                                ":authority"
                            ) {
                                f.first to "u@server.test"
                            } else {
                                f
                            }
                        },
                    )
                },
            )
        }

    /**
     * A scheme is case-insensitive (RFC 3986 section 3.1, RFC 9110 section 4.2.3): `:scheme` `HTTPS` with userinfo in
     * `:authority`, or with no authority at all, is as malformed as with `https` (RFC 9113 section 8.3.1); and pseudo-header
     * fields in trailers are malformed (section 8.1).
     */
    @Test fun negative_schemeCaseAndTrailerPseudoHeaders() =
        serverTest {
            fun req(
                scheme: String,
                authority: String?,
            ) = listOfNotNull(":method" to "GET", ":scheme" to scheme, authority?.let { ":authority" to it }, ":path" to "/x")
            val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/x")
            assertMalformed(
                "HTTPS with userinfo" to { headers(it, req("HTTPS", "user:pw@server.test")) },
                "Http with userinfo" to { headers(it, req("Http", "user@server.test")) },
                "hTtPs with userinfo in host" to { headers(it, req("hTtPs", null) + ("host" to "user@server.test")) },
                "HTTPS without an authority" to { headers(it, req("HTTPS", null)) },
                "ftp with userinfo in host" to { headers(it, req("ftp", null) + ("host" to "u:p@server.test")) },
                ":authority in trailers" to {
                    headers(it, post, endStream = false)
                    data(it, "abc".encodeToByteArray(), endStream = false)
                    headers(it, listOf(":authority" to "victim.test"), endStream = true)
                },
                ":scheme in trailers" to {
                    headers(it, post, endStream = false)
                    headers(it, listOf("x-a" to "1", ":scheme" to "http"), endStream = true)
                },
            )
        }

    /**
     * The `Host` the application sees is `uri-host [ ":" port ]` (RFC 9110 section 7.2): the userinfo a scheme other than
     * http and https lets `:authority` carry is not part of it; and a `host` in the request's trailers stays out of the
     * header section (RFC 9110 section 6.5.1: a recipient MUST NOT merge it).
     */
    @Test fun negative_noUserinfoReachesTheApplicationsHost() =
        serverTest {
            val (server, port) =
                h2Server {
                    routing {
                        get("/") {
                            call.respondText(
                                "${call.request.headers["Host"]}|${call.request.local.serverHost}|${call.request.local.serverPort}",
                            )
                        }
                        post("/") {
                            val body = call.receiveText()
                            call.respondText("${call.request.headers.getAll("Host")}|${call.request.local.serverHost}|$body")
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()

                    suspend fun body(id: Int): String {
                        val frames = ArrayList<RawFrame>()
                        assertNotNull(
                            raw.await { f ->
                                if (f.stream == id) frames += f
                                f.stream == id && (f.endStream || f.type == RawFrame.RST_STREAM)
                            },
                        )
                        assertEquals(RawFrame.HEADERS, frames.first().type, "$frames")
                        return frames.filter { it.type == RawFrame.DATA }.fold(ByteArray(0)) { a, f -> a + f.payload }.decodeToString()
                    }
                    raw.headers(1, listOf(":method" to "GET", ":scheme" to "ftp", ":authority" to "u:p@server.test:8443", ":path" to "/"))
                    assertEquals("server.test:8443|server.test|8443", body(1))
                    raw.headers(
                        3,
                        listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/"),
                        endStream = false,
                    )
                    raw.data(3, "abc".encodeToByteArray(), endStream = false)
                    raw.headers(3, listOf("host" to "victim.test"), endStream = true)
                    assertEquals("[server.test]|server.test|abc", body(3))
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9113 section 8.1.1: content that does not match content-length. */
    @Test fun negative_contentLengthMismatch() =
        serverTest {
            val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/x")
            assertMalformed(
                "less content" to {
                    headers(it, post + ("content-length" to "5"), endStream = false)
                    data(it, "abc".encodeToByteArray(), endStream = true)
                },
                "more content" to {
                    headers(it, post + ("content-length" to "2"), endStream = false)
                    data(it, "abc".encodeToByteArray(), endStream = true)
                },
                "content-length on a request ended by its HEADERS" to { headers(it, post + ("content-length" to "5")) },
                "invalid content-length" to { headers(it, post + ("content-length" to "x"), endStream = false) },
            )
        }

    /** A body that stops arriving fails the handler's read; the call is answered 408 (as on HTTP/1.1), the connection goes on. */
    @Test fun negative_requestBodyStallIs408() =
        serverTest {
            val statuses = Channel<Int?>(Channel.UNLIMITED)
            val (server, port) =
                h2Server(configure = {
                    tcp { idleTimeout = 1.seconds }
                    observability {
                        eventListener =
                            object : KuicksilverServerEventListener() {
                                override fun requestEnded(
                                    protocol: HttpProtocolVersion,
                                    call: ApplicationCall,
                                    cause: Throwable?,
                                ) {
                                    statuses.trySend(call.response.status()?.value)
                                }
                            }
                    }
                }) { routing { post("/") { call.respondText(call.receiveText()) } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                    raw.headers(1, post + ("content-length" to "10"), endStream = false)
                    raw.data(1, "abc".encodeToByteArray(), endStream = false)
                    assertEquals(408, withTimeout(15.seconds) { statuses.receive() })
                    val h = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    assertTrue(h.endStream || raw.await { it.stream == 1 && it.endStream } != null)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * HTTP/2 connections count against the TCP connection limits like HTTP/1.1 ones (one socket each, from accept until it
     * is released): with `tcp { maxConnectionsPerIp = 1 }` and an HTTP/2 connection open and served, a second client from the
     * same address is closed at accept, before its TLS handshake; once the first is closed the address is served again.
     */
    @Test fun negative_connectionLimitCountsH2() =
        serverTest {
            val (server, port) = h2TlsServer({ tcp { maxConnectionsPerIp = 1 } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    assertEquals("h2", raw.alpn)
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    assertNotNull(raw.await(within = 15.seconds) { it.stream == 1 && it.endStream }, "the first request is answered")
                    val probe = KuicksilverServerProbe.snapshot(server.engine)
                    assertEquals(1L, probe["server.h2Connections"])
                    assertEquals(1L, probe["server.tcpConnections"])
                    assertTrue(
                        runCatching { RawH2Client.connect(port).close() }.isFailure,
                        "a second connection from 127.0.0.1 was accepted",
                    )
                    withTimeout(10.seconds) { server.engine.refusedPerIp.first { it == 1L } }
                }
                server.engine.awaitTcpConnections(0)
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    assertNotNull(raw.await(within = 15.seconds) { it.stream == 1 && it.endStream }, "served again")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An HTTP/1.1 upgrade has no meaning in HTTP/2 (RFC 9113 section 8.6): the engine answers 501, and the call reports
     * that 501, as listeners and logs read it.
     */
    @Test fun upgradeIs501AndReportedSo() =
        serverTest {
            lateinit var reported: Channel<HttpStatusCode?>
            val (server, port) =
                h2Server {
                    reported = reportedStatuses()
                    routing {
                        get("/up") {
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job = Job().also { it.complete() }
                                },
                            )
                        }
                    }
                }
            try {
                client().use { c ->
                    val r = withTimeout(10.seconds) { c.get("https://127.0.0.1:$port/up") }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals(HttpStatusCode.NotImplemented, r.status)
                }
                assertEquals(HttpStatusCode.NotImplemented, withTimeout(5.seconds) { reported.receive() })
            } finally {
                server.stop(100, 500)
            }
        }
}
