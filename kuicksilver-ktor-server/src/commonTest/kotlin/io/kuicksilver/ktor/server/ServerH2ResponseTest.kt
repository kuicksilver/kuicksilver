// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.prepareHead
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.request.receiveChannel
import io.ktor.server.request.uri
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.http2Settings
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.WakesWithNothing
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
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
 * What the server engine puts on the wire for an HTTP/2 call: the fields RFC 9110 asks of an origin server, content that
 * matches its length (RFC 9113 section 8.1.1), the stream's end in every case (a response, a reset, NO_ERROR after an
 * early response), and the connection-level limits and deadlines (REFUSED_STREAM, the send stall, the idle GOAWAY).
 */
class ServerH2ResponseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun client() =
        HttpClient(KuicksilverClient) {
            expectSuccess = false
            engine {
                tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                http3 { enabled = false }
            }
        }

    private val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")

    /**
     * Content from a channel of the application's whose wait comes back with nothing while it is open: no end of the
     * response, whether its length was declared or not.
     */
    @Test fun aWaitThatBringsNothingIsNoEnd() =
        serverTest {
            val content = ByteArray(20_003) { (it * 31 + it / 251).toByte() }

            fun answer(length: Long?) =
                object : OutgoingContent.ReadChannelContent() {
                    override val contentLength: Long? = length

                    override fun readFrom() =
                        WakesWithNothing(listOf(null, content.copyOf(3), null, content.copyOfRange(3, content.size), null))
                }
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/open") { call.respond(answer(null)) }
                        get("/declared") { call.respond(answer(content.size.toLong())) }
                    }
                }
            try {
                client().use { c ->
                    for (path in listOf("open", "declared")) {
                        val r = withTimeout(10.seconds) { c.get("https://127.0.0.1:$port/$path") }
                        assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                        assertContentEquals(content, withTimeout(10.seconds) { r.bodyAsBytes() }, path)
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9110 section 6.6.1 (Date on 2xx to 4xx, the engine's own 425 included) and section 8.6 (no length on 204, 304). */
    @Test fun originFieldsAndFraming() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/ok") { call.respondText("ok") }
                        get("/204") { call.respond(HttpStatusCode.NoContent) }
                        get("/304") { call.respond(HttpStatusCode.NotModified) }
                        get("/boom") { error("the handler failed") }
                        post("/early") { call.respondText("never") }
                    }
                }
            try {
                client().use { c ->
                    val base = "https://127.0.0.1:$port"
                    val ok = withTimeout(10.seconds) { c.get("$base/ok") }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, ok.version)
                    assertNotNull(ok.headers["Date"])
                    val noContent = withTimeout(10.seconds) { c.get("$base/204") }
                    assertEquals(204, noContent.status.value)
                    assertNull(noContent.headers["Content-Length"])
                    val notModified = withTimeout(10.seconds) { c.get("$base/304") }
                    assertEquals(304, notModified.status.value)
                    assertNull(notModified.headers["Content-Length"])
                    val boom = withTimeout(10.seconds) { c.get("$base/boom") }
                    assertEquals(500, boom.status.value) // the handler's exception, answered as on HTTP/1.1
                    val early =
                        withTimeout(10.seconds) {
                            c.post("$base/early") {
                                header("Early-Data", "1")
                                setBody("x")
                            }
                        }
                    assertEquals(425, early.status.value) // RFC 8470 section 5.1
                    assertNotNull(early.headers["Date"])
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9110 section 8.6: a HEAD or 304 response MUST NOT carry a Content-Length other than the one a GET or a 200 would
     * have had. The application's value goes out alone, without Ktor's `content-length: 0` for the empty content.
     */
    @Test fun headAnd304KeepTheApplicationsLengthAlone() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        route("/len", io.ktor.http.HttpMethod.Head) {
                            handle {
                                call.response.headers.append(io.ktor.http.HttpHeaders.ContentLength, "1234", safeOnly = false)
                                call.respond(HttpStatusCode.OK)
                            }
                        }
                        get("/304") {
                            call.response.headers.append(io.ktor.http.HttpHeaders.ContentLength, "1234", safeOnly = false)
                            call.respond(HttpStatusCode.NotModified)
                        }
                    }
                }
            try {
                client().use { c ->
                    val base = "https://127.0.0.1:$port"
                    // streamed, not saved: Ktor's client checks a saved body against its Content-Length, a 304's too
                    val head = withTimeout(10.seconds) { c.prepareHead("$base/len").execute { it.version to it.headers } }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, head.first)
                    assertEquals(listOf("1234"), head.second.getAll(io.ktor.http.HttpHeaders.ContentLength))
                    val notModified = withTimeout(10.seconds) { c.prepareGet("$base/304").execute { it.status.value to it.headers } }
                    assertEquals(304, notModified.first)
                    assertEquals(listOf("1234"), notModified.second.getAll(io.ktor.http.HttpHeaders.ContentLength))
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9113 section 8.1.1: a response never goes out with content that does not match its content-length. */
    @Test fun negative_contentNotMatchingItsLengthResetsTheStream() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/short") { call.respondBytesWriter(contentLength = 10) { writeFully(ByteArray(3)) } }
                        get("/long") { call.respondBytesWriter(contentLength = 2) { writeFully(ByteArray(5)) } }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    for ((id, path) in listOf(1 to "/short", 3 to "/long")) {
                        raw.headers(id, RawH2Client.get(path))
                        val frames = ArrayList<RawFrame>()
                        withTimeout(10.seconds) {
                            while (true) {
                                val f = assertNotNull(raw.readFrame(), "$path: $frames")
                                frames += f
                                if (f.stream == id && (f.type == RawFrame.RST_STREAM || f.endStream)) break
                            }
                        }
                        val end = frames.last()
                        assertEquals(RawFrame.RST_STREAM, end.type, "$path: $frames")
                        assertEquals(0x2L, end.errorCode, path) // INTERNAL_ERROR
                        val sent = frames.filter { it.stream == id && it.type == RawFrame.DATA }.sumOf { it.payload.size }
                        assertTrue(sent <= if (path == "/long") 2 else 3, "$path: $sent bytes went out")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The same for content in hand (`respondBytes` and the like): a content-length that does not match the array is caught
     * before anything is sent. A content-length smaller than the array sends no DATA at all, only RST_STREAM
     * INTERNAL_ERROR; so does a larger one.
     */
    @Test fun negative_bytesNotMatchingTheirLengthSendNoData() =
        serverTest {
            fun bytes(
                declared: Long,
                size: Int,
            ) = object : io.ktor.http.content.OutgoingContent.ByteArrayContent() {
                override val contentLength: Long = declared

                override fun bytes(): ByteArray = ByteArray(size) { 'x'.code.toByte() }
            }
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/smaller") { call.respond(bytes(declared = 3, size = 40_000)) }
                        get("/larger") { call.respond(bytes(declared = 10, size = 5)) }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    for ((id, path) in listOf(1 to "/smaller", 3 to "/larger")) {
                        raw.headers(id, RawH2Client.get(path))
                        val frames = ArrayList<RawFrame>()
                        withTimeout(10.seconds) {
                            while (true) {
                                val f = assertNotNull(raw.readFrame(), "$path: $frames")
                                frames += f
                                if (f.stream == id && (f.type == RawFrame.RST_STREAM || f.endStream)) break
                            }
                        }
                        val end = frames.last()
                        assertEquals(RawFrame.RST_STREAM, end.type, "$path: $frames")
                        assertEquals(0x2L, end.errorCode, path) // INTERNAL_ERROR
                        assertTrue(frames.none { it.stream == id && it.type == RawFrame.DATA }, "$path: DATA went out: $frames")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A 32 MiB `respondBytes` goes out whole over HTTP/2, every byte in order. The size is the point: this runs in the
     * Android device step too, where an Android 10 image has a 48 MiB heap growth limit, and 3cd5db6e5 fixed a
     * respondFromBytes that wrapped the whole array in a `ByteReadChannel` (which copies it), so a 32 MiB response took
     * 64 MiB and ran out of memory after its head went out (the stream was reset with CANCEL). `RespondBytesHeapJvmTest`
     * runs the same with a 48 MiB heap on the JVM.
     */
    @Test fun largeBytesResponseGoesOutWhole() = serverTest { respondBytesOver(HttpProtocolVersion.HTTP_2_0, 32 shl 20) }

    /** A call that ends without a response leaves no stream waiting: it is reset with INTERNAL_ERROR (RFC 9113 section 8.1). */
    @Test fun negative_callWithoutAResponseResetsItsStream() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    intercept(ApplicationCallPipeline.Plugins) { if (context.request.uri == "/none") finish() }
                    routing { get("/{...}") { call.respondText("ok") } }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get("/none"))
                    val f = assertNotNull(raw.await { it.stream == 1 && it.type != RawFrame.WINDOW_UPDATE })
                    assertEquals(RawFrame.RST_STREAM, f.type, "$f")
                    assertEquals(0x2L, f.errorCode)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A call cancelled before it answered (the server's stop past its grace period, a call the application cancelled) is
     * reset with CANCEL (RFC 9113 section 7: "the stream is no longer needed"), never INTERNAL_ERROR: the server abandons
     * the request on purpose, nothing failed. CANCEL is what H3_REQUEST_CANCELLED maps to (RFC 9114 appendix A.4.1), which
     * the engine's HTTP/3 path sends for such a request; a call that fails after its response was committed keeps
     * INTERNAL_ERROR ([negative_contentNotMatchingItsLengthResetsTheStream]). The call here cancels its own coroutine, as
     * the stop's cancellation does, but with the connection kept: at the stop the connection usually closes before the
     * reset can go out. Before, the cancellation was reset as an internal error. Twice on one connection, and the
     * connection serves a request after them.
     */
    @Test fun negative_aCancelledCallIsResetWithCancel() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/cancelled") {
                            call.coroutineContext.cancel(kotlinx.coroutines.CancellationException("the call is no longer needed"))
                            kotlinx.coroutines.awaitCancellation()
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    for (id in listOf(1, 3)) {
                        raw.headers(id, RawH2Client.get("/cancelled"))
                        val f = assertNotNull(raw.await { it.stream == id && it.type != RawFrame.WINDOW_UPDATE }, "stream $id")
                        assertEquals(RawFrame.RST_STREAM, f.type, "$f")
                        assertEquals(0x8L, f.errorCode, "stream $id: CANCEL, not INTERNAL_ERROR")
                    }
                    raw.headers(5, RawH2Client.get("/ok"))
                    val h = assertNotNull(raw.await { it.stream == 5 && it.type != RawFrame.WINDOW_UPDATE })
                    assertEquals(RawFrame.HEADERS, h.type, "$h")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9113 section 8.6: no 101, and a 1xx is never a final response: the application's one goes out as a 500. */
    @Test fun negative_finalInterimStatusIs500() =
        serverTest {
            val ended = CompletableDeferred<HttpStatusCode?>()
            val (server, port) =
                h2TlsServer(configure = {
                    observability {
                        eventListener =
                            object : KuicksilverServerEventListener() {
                                override fun requestEnded(
                                    protocol: HttpProtocolVersion,
                                    call: io.ktor.server.application.ApplicationCall,
                                    cause: Throwable?,
                                ) {
                                    ended.complete(call.response.status())
                                }
                            }
                    }
                }) { routing { get("/") { call.respond(HttpStatusCode.SwitchingProtocols) } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    val h = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    assertEquals(0x8e.toByte(), h.payload[0], ":status 500 (static index 14)")
                    assertTrue(h.endStream)
                }
                // the call says what was sent: listeners and logs see the 500, not the application's 1xx
                assertEquals(HttpStatusCode.InternalServerError, withTimeout(10.seconds) { ended.await() })
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9113 section 8.1: a response complete before the request is stopped with RST_STREAM NO_ERROR after it. */
    @Test fun earlyResponseStopsTheRequestWithNoError() =
        serverTest {
            val (server, port) = h2TlsServer { routing { post("/") { call.respondText("early") } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, post, endStream = false)
                    raw.data(1, "a".encodeToByteArray(), endStream = false)
                    val frames = ArrayList<RawFrame>()
                    withTimeout(10.seconds) {
                        while (true) {
                            val f = assertNotNull(raw.readFrame(), "$frames")
                            if (f.stream == 1) frames += f
                            if (f.stream == 1 && f.type == RawFrame.RST_STREAM) break
                        }
                    }
                    assertTrue(frames.any { it.type == RawFrame.DATA && it.endStream }, "the response is complete first: $frames")
                    assertEquals(0x0L, frames.last().errorCode)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A handler that cancels the request body (Ktor's `receiveStream().use { }` does when its block ends) before the
     * client ended the request goes on: its response arrives whole, and only then is the client stopped, with NO_ERROR (RFC
     * 9113 section 8.1), as on HTTP/1.1 and HTTP/3.
     */
    @Test fun negative_aHandlerThatCancelsTheRequestBodyStillAnswers() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        post("/") {
                            val body = call.receiveChannel()
                            body.readAvailable(ByteArray(1), 0, 1)
                            body.cancel(null)
                            yield() // a cancelled call would end here
                            call.respondText("too large", status = HttpStatusCode.PayloadTooLarge)
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, post, endStream = false)
                    raw.data(1, "a".encodeToByteArray(), endStream = false)
                    val frames = ArrayList<RawFrame>()
                    withTimeout(10.seconds) {
                        while (frames.lastOrNull()?.type != RawFrame.RST_STREAM) {
                            val f = assertNotNull(raw.readFrame(), "$frames")
                            if (f.stream == 1) frames += f
                        }
                    }
                    assertEquals(0x0L, frames.last().errorCode, "NO_ERROR: $frames")
                    val content = frames.filter { it.type == RawFrame.DATA }
                    assertEquals("too large", content.joinToString("") { it.payload.decodeToString() })
                    assertTrue(content.last().endStream, "the response is complete first: $frames")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9113 section 5.1.2: a stream above our SETTINGS_MAX_CONCURRENT_STREAMS is refused, the others go on. */
    @Test fun negative_streamAboveTheConcurrencyLimitIsRefused() =
        serverTest {
            val release = CompletableDeferred<Unit>()
            val started = CompletableDeferred<Unit>()
            val (server, port) =
                h2TlsServer(configure = {
                    http2 { settings { maxConcurrentStreams = 1 } }
                }) {
                    routing {
                        get("/") {
                            started.complete(Unit)
                            release.await()
                            call.respondText("ok")
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    withTimeout(10.seconds) { started.await() }
                    raw.headers(3, RawH2Client.get())
                    val refused = assertNotNull(raw.await { it.stream == 3 })
                    assertEquals(RawFrame.RST_STREAM, refused.type)
                    assertEquals(0x7L, refused.errorCode) // REFUSED_STREAM
                    release.complete(Unit)
                    assertNotNull(raw.await { it.stream == 1 && it.endStream })
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A client that grants no window: the response waits the send-stall deadline, then its stream is reset (CANCEL). */
    @Test fun negative_clientGrantingNoWindowGetsItsStreamReset() =
        serverTest {
            val (server, port) =
                h2TlsServer(configure = { sendStallTimeoutForTest = 1.seconds }) {
                    routing { get("/") { call.respondBytes(ByteArray(100_000)) } }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface(0x4 to 0L) // SETTINGS_INITIAL_WINDOW_SIZE = 0
                    raw.headers(1, RawH2Client.get())
                    val f = assertNotNull(raw.await(within = 15.seconds) { it.stream == 1 && it.type != RawFrame.HEADERS })
                    assertEquals(RawFrame.RST_STREAM, f.type, "$f")
                    assertEquals(0x8L, f.errorCode)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9113 section 9.1: a connection without requests for the idle timeout gets GOAWAY (two steps) and closes. */
    @Test fun idleConnectionGetsGoAwayAndCloses() =
        serverTest {
            val (server, port) =
                h2TlsServer(configure = { tcp { idleTimeout = 1.seconds } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    assertNotNull(raw.await { it.stream == 1 && it.endStream })
                    val first = assertNotNull(raw.await(within = 15.seconds) { it.type == RawFrame.GOAWAY })
                    assertEquals(Int.MAX_VALUE, first.lastStreamId)
                    val ping = assertNotNull(raw.await { it.type == RawFrame.PING && it.flags and 1 == 0 })
                    raw.write(RawH2Client.frame(RawFrame.PING, 1, 0, ping.payload))
                    val rest = raw.readToEnd()
                    val last = assertNotNull(rest.lastOrNull { it.type == RawFrame.GOAWAY }, "$rest")
                    assertEquals(1, last.lastStreamId)
                    assertEquals(0L, last.errorCode)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Ktor's connection point describes the connection: `https` whatever the request's `:scheme` (RFC 9113 section 8.3.1
     * allows other schemes there; the request did arrive over TLS).
     */
    @Test fun connectionPointSchemeIsTheConnections() =
        serverTest {
            val schemes = Channel<String>(Channel.UNLIMITED)
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/") {
                            schemes.trySend(call.request.local.scheme)
                            call.respondText("ok")
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get().map { if (it.first == ":scheme") ":scheme" to "http" else it })
                    assertEquals("https", withTimeout(10.seconds) { schemes.receive() })
                }
            } finally {
                server.stop(100, 500)
            }
        }
}

/** The byte at [i] of [respondBytesOver]'s content. */
private fun pattern(i: Int): Byte = (i % 251).toByte()

/**
 * Serves a `respondBytes` of [size] bytes over [version] and reads it with the Kuicksilver client as it streams (nothing
 * kept), checking its length and every byte. Only the server's array is ever whole in memory. The client's stream windows stay
 * at 512 KiB: grown to their 6 MiB, as on a slow host, what waits for a reader that pauses needs 16 MiB more heap over HTTP/3.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal suspend fun respondBytesOver(
    version: HttpProtocolVersion,
    size: Int,
) {
    val (server, port) =
        tlsServer {
            routing { get("/big") { call.respondBytes(ByteArray(size) { pattern(it) }) } }
        }
    try {
        HttpClient(KuicksilverClient) {
            engine {
                tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                http2 {
                    enabled = version == HttpProtocolVersion.HTTP_2_0
                    settings { maxStreamWindow = initialStreamWindow }
                }
                http3 {
                    enabled = version == HttpProtocolVersion.HTTP_3_0
                    if (enabled) discovery = Http3Discovery.H3Only
                    quic { flowControl { maxStreamWindow = initialStreamWindow } }
                }
            }
        }.use { c ->
            withTimeout(60.seconds) {
                c.prepareGet("https://127.0.0.1:$port/big").execute { r ->
                    assertEquals(version, r.version)
                    assertEquals(size.toLong(), r.headers[io.ktor.http.HttpHeaders.ContentLength]?.toLong())
                    val body = r.bodyAsChannel()
                    val buf = ByteArray(65_536)
                    var n = 0
                    while (true) {
                        val k = body.readAvailable(buf, 0, buf.size)
                        if (k < 0) break
                        for (j in 0 until k) if (buf[j] != pattern(n + j)) throw AssertionError("byte ${n + j} differs")
                        n += k
                    }
                    assertEquals(size, n, "the whole content")
                }
            }
        }
    } finally {
        server.stop(100, 500)
    }
}
