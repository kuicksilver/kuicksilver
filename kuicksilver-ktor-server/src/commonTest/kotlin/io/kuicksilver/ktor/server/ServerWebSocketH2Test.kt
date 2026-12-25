// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.content.OutgoingContent
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.server.websocket.webSocketRaw
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.ktor.websocket.CloseReason
import io.ktor.websocket.Frame
import io.ktor.websocket.RawWebSocket
import io.ktor.websocket.close
import io.ktor.websocket.readReason
import io.ktor.websocket.readText
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.http2Settings
import io.kuicksilver.http2.runtime.H2ClientConnection
import io.kuicksilver.http2.runtime.H2ClientStream
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.ktor.network.websocket.perMessageDeflate
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.io.readByteArray
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import io.ktor.client.plugins.websocket.webSocket as clientWebSocket
import io.ktor.client.request.get as clientGet

/**
 * WebSockets over HTTP/2 (RFC 8441) through Ktor's own `webSocket {}` routes: the server engine with `http2` advertises
 * SETTINGS_ENABLE_CONNECT_PROTOCOL (`webSockets { overHttp2 }`, on by default), takes an Extended CONNECT with `:protocol =
 * websocket` as Ktor's upgrade request and answers it with `:status 200`; the stream then carries the frames. The client
 * here is the HTTP/2 runtime driven by hand, so every field and status is the server's own.
 */
class ServerWebSocketH2Test {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val version13 = listOf("sec-websocket-version" to "13")

    private fun Application.echo() {
        install(WebSockets)
        routing {
            webSocket("/ws") {
                for (frame in incoming) if (frame is Frame.Text) send(Frame.Text("${call.request.httpVersion}:" + frame.readText()))
            }
        }
    }

    /** An HTTP/2 client connection to 127.0.0.1:[port] (TLS, ALPN `h2`), its server's SETTINGS in hand, for [block]. */
    private suspend fun <T> h2(
        port: Int,
        onChange: () -> Unit = {},
        settings: Http2Settings = Http2Settings.Default,
        block: suspend (H2ClientConnection) -> T,
    ): T {
        val selector = SelectorManager(Dispatchers.IO)
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            val t = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(ServerFixtures.clientTls(alpn = listOf("h2")))
            try {
                assertEquals("h2", t.negotiatedAlpn)
                val c =
                    H2ClientConnection.start(
                        t.openReadChannel(),
                        t.openWriteChannel(),
                        settings,
                        scope,
                        Duration.INFINITE,
                        { t.close() },
                        onChange,
                    )
                withTimeout(10.seconds) { c.awaitServerSettings() }
                try {
                    return block(c)
                } finally {
                    c.abort(kotlinx.io.IOException("the test is over"))
                }
            } finally {
                t.close()
            }
        } finally {
            scope.cancel()
            selector.close()
        }
    }

    private fun H2ClientConnection.connect(
        protocol: String = "websocket",
        path: String = "/ws",
        fields: List<Pair<String, String>> = version13,
    ): H2ClientStream {
        assertTrue(tryReserve())
        return open("CONNECT", "https", "server.test", path, fields, endStream = false, protocol = protocol)
    }

    /**
     * RFC 6455 section 5.5.2 over HTTP/2 (RFC 8441): a raw session sends its Close and returns at once; the client's Ping
     * still gets its Pong, and the server's END_STREAM comes after the client's Close. Before, the engine stopped the
     * input guard as soon as the handler returned: END_STREAM followed the Close and the Ping went unanswered.
     */
    @Test fun negative_pingAfterARawSessionsCloseIsAnswered() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing {
                        webSocketRaw("/ws") { outgoing.send(Frame.Close(CloseReason(CloseReason.Codes.NORMAL, "bye"))) }
                    }
                }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    coroutineScopeWithJob { scope ->
                        val out = ByteChannel()
                        scope.launch { runCatching { s.sendBody(out, stallMillis = null) { error("no stall") } } }
                        val key = byteArrayOf(0x11, 0x22, 0x33, 0x44)

                        fun masked(
                            b0: Int,
                            payload: ByteArray,
                        ) = byteArrayOf(b0.toByte(), (0x80 or payload.size).toByte()) + key +
                            ByteArray(payload.size) { (payload[it].toInt() xor key[it % 4].toInt()).toByte() }

                        suspend fun frame(): Pair<Int, String> {
                            val b0 = s.body.readByte().toInt() and 0xff
                            val length = s.body.readByte().toInt() and 0x7f
                            return b0 to s.body.readByteArray(length).decodeToString()
                        }
                        withTimeout(10.seconds) {
                            assertEquals(0x88, frame().first, "the server's Close")
                            out.writeFully(masked(0x89, "raw".encodeToByteArray()))
                            out.flush()
                            assertEquals(0x8A to "raw", frame(), "the Pong after the raw session's Close")
                            out.writeFully(masked(0x88, byteArrayOf(0x03, 0xE8.toByte())))
                            out.flushAndClose()
                            assertTrue(s.body.readBuffer().exhausted(), "nothing more, then END_STREAM")
                        }
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A client-side WebSocket session on [s]: its output is sent as the stream's DATA, ended with END_STREAM. */
    private fun CoroutineScope.session(s: H2ClientStream): Pair<io.ktor.websocket.WebSocketSession, ByteWriteChannel> {
        val out = ByteChannel()
        launch { runCatching { s.sendBody(out, stallMillis = null) { error("no stall") } } }
        return RawWebSocket(s.body, out, masking = true, coroutineContext = coroutineContext) to out
    }

    /**
     * RFC 9218 section 10.1 with RFC 8441: an HTTP/2 WebSocket is an Extended CONNECT stream (`:method` CONNECT, while Ktor
     * sees a GET), so the server schedules it as a tunnel: RFC 9218's defaults without a signal (section 4: u=3, i=?0) and
     * one frame in 16 even behind more urgent streams. This checks that the engine schedules it so (a tunnel, u=3, i=?0) and
     * that its answer comes next to a u=0 response that does not end by itself (it streams until the test has the answer),
     * which then ends in order. It does not pin the share: the urgent stream is not queued at every moment, so the answer
     * can pass without it; `PriorityTest.tunnelGetsShareBehindMoreUrgentResponse` pins the share.
     *
     * Before, the response was 32 MiB and the answer had to come before half of it: a race between the WebSocket's round
     * trip and the speed of the transfer, which a slow host lost (a linux/amd64 container on an arm64 Mac: both directions
     * of the round trip took 20 to 60 ms, the client's ping included, which no server scheduling touches, while the
     * response moved 10 MB).
     */
    @Test fun webSocketIsScheduledAsATunnelAndAnswersNextToAnUrgentResponse() =
        serverTest {
            val scheduled = CompletableDeferred<Triple<Boolean, Int, Boolean>>()
            val answered = CompletableDeferred<Unit>()
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing {
                        webSocket("/ws") {
                            val engineCall = (call as io.ktor.server.routing.RoutingCall).pipelineCall.engineCall
                            val h2 = (engineCall as io.kuicksilver.ktor.server.h2.H2Call).h2
                            scheduled.complete(Triple(h2.scheduledAsTunnel, h2.urgency, h2.incremental))
                            for (frame in incoming) {
                                if (frame is Frame.Text) {
                                    send(
                                        Frame.Text("${call.request.httpVersion}:" + frame.readText()),
                                    )
                                }
                            }
                        }
                        // streams until the WebSocket answered, a megabyte at a time
                        get("/big") {
                            val chunk = ByteArray(1 shl 20)
                            call.respondBytesWriter {
                                while (!answered.isCompleted) writeFully(chunk)
                            }
                        }
                    }
                }
            try {
                val windows =
                    http2Settings {
                        initialStreamWindow = 1 shl 26
                        maxStreamWindow = 1 shl 26
                        initialConnectionWindow = 1 shl 27
                        maxConnectionWindow = 1 shl 27
                    }
                h2(port, settings = windows) { c ->
                    val ws = c.connect()
                    assertEquals(200, ws.response().status)
                    assertEquals(Triple(true, 3, false), withTimeout(10.seconds) { scheduled.await() }, "(tunnel, urgency, incremental)")
                    coroutineScopeWithJob { scope ->
                        val (session, _) = scope.session(ws)
                        assertTrue(c.tryReserve())
                        val big = c.open("GET", "https", "server.test", "/big", listOf("priority" to "u=0"), endStream = true)
                        assertEquals(200, big.response().status)
                        val received = kotlinx.coroutines.flow.MutableStateFlow(0L)
                        val reader =
                            scope.launch {
                                val buf = ByteArray(65_536)
                                while (true) {
                                    val n = big.body.readAvailable(buf, 0, buf.size)
                                    if (n < 0) break
                                    received.value += n
                                }
                            }
                        withTimeout(20.seconds) { received.first { it >= 1L shl 20 } } // the response is streaming
                        session.outgoing.send(Frame.Text("ping"))
                        assertEquals("HTTP/2:ping", (withTimeout(20.seconds) { session.incoming.receive() } as Frame.Text).readText())
                        answered.complete(Unit)
                        withTimeout(60.seconds) { reader.join() } // read to its end: the stream ends in order, no reset
                        big.release()
                        session.outgoing.send(Frame.Close(CloseReason(CloseReason.Codes.NORMAL, "bye")))
                    }
                    ws.release()
                }
            } finally {
                answered.complete(Unit)
                server.stop(100, 500)
            }
        }

    @Test fun echoOverExtendedConnect() =
        serverTest {
            val (server, port) = h2TlsServer { echo() }
            try {
                h2(port) { c ->
                    assertTrue(c.serverAllowsExtendedConnect, "SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 (RFC 8441 section 3)")
                    val s = c.connect()
                    val head = s.response()
                    assertEquals(200, head.status, "RFC 8441 section 5: a 2xx, never 101 (RFC 9113 section 8.6)")
                    // RFC 8441 section 5: no Sec-WebSocket-Accept, no connection-specific fields; RFC 9110 section 9.3.6: no
                    // content-length on a 2xx to CONNECT
                    val names = head.fields.map { it.first }
                    for (n in listOf("sec-websocket-accept", "connection", "upgrade", "content-length", "transfer-encoding")) {
                        assertTrue(n !in names, "$n in ${head.fields}")
                    }
                    coroutineScopeWithJob { scope ->
                        val (ws, _) = scope.session(s)
                        ws.outgoing.send(Frame.Text("ping"))
                        assertEquals("HTTP/2:ping", (ws.incoming.receive() as Frame.Text).readText())
                        ws.outgoing.send(Frame.Close(CloseReason(CloseReason.Codes.NORMAL, "bye")))
                        assertEquals(CloseReason.Codes.NORMAL.code, (ws.incoming.receive() as Frame.Close).readReason()?.code)
                        // RFC 8441 section 5: the orderly close is the server's END_STREAM, not a reset
                        assertTrue(withTimeout(10.seconds) { s.awaitServerEnd() })
                    }
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Our client against our server: the client's WebSocket goes as an Extended CONNECT on the HTTP/2 connection its GET
     * opened (one TCP connection for both), the server's `webSocket {}` route sees an HTTP/2 call, and both directions
     * end in order.
     */
    @Test fun kuicksilverClientOverH2() =
        serverTest {
            val opened =
                kotlinx.coroutines.channels.Channel<io.ktor.http.HttpProtocolVersion>(
                    kotlinx.coroutines.channels.Channel.UNLIMITED,
                )
            val closed = CompletableDeferred<CloseReason?>()
            val (server, port) =
                h2TlsServer(configure = {
                    observability {
                        eventListener =
                            object : KuicksilverServerEventListener() {
                                override fun connectionOpened(
                                    protocol: io.ktor.http.HttpProtocolVersion,
                                    remote: InetSocketAddress?,
                                ) {
                                    opened.trySend(protocol)
                                }
                            }
                    }
                }) {
                    install(WebSockets)
                    routing {
                        get("/") { call.respondText("ok") }
                        webSocket("/ws") {
                            for (frame in incoming) {
                                if (frame is Frame.Text) {
                                    send(
                                        Frame.Text("${call.request.httpVersion}:" + frame.readText()),
                                    )
                                }
                            }
                            closed.complete(closeReason.await())
                        }
                    }
                }
            try {
                io.ktor.client
                    .HttpClient(io.kuicksilver.ktor.client.Kuicksilver) {
                        install(io.ktor.client.plugins.websocket.WebSockets)
                        engine {
                            tls {
                                trust =
                                    io.kuicksilver.tls.TrustConfig
                                        .AnchoredCa(listOf(io.kuicksilver.tls.Certificate(TestCerts.testCa)))
                            }
                            http3 { enabled = false }
                        }
                    }.use { c ->
                        assertEquals(
                            io.ktor.http.HttpProtocolVersion.HTTP_2_0,
                            withTimeout(10.seconds) { c.clientGet("https://127.0.0.1:$port/") }.version,
                        )
                        withTimeout(10.seconds) {
                            c.clientWebSocket("wss://127.0.0.1:$port/ws") {
                                assertEquals(io.ktor.http.HttpProtocolVersion.HTTP_2_0, call.response.version)
                                send(Frame.Text("hello"))
                                assertEquals("HTTP/2:hello", (incoming.receive() as Frame.Text).readText())
                            }
                        }
                        assertEquals(CloseReason.Codes.NORMAL.code, withTimeout(10.seconds) { closed.await() }?.code)
                    }
                assertEquals(io.ktor.http.HttpProtocolVersion.HTTP_2_0, opened.receive())
                assertTrue(opened.tryReceive().isFailure, "one connection for the GET and the WebSocket")
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9110 section 7.8: upgrade tokens are case-insensitive, so `:protocol = WebSocket` is a WebSocket too. */
    @Test fun protocolTokenInAnyCase() =
        serverTest {
            val (server, port) = h2TlsServer { echo() }
            try {
                h2(port) { c ->
                    val s = c.connect(protocol = "WebSocket")
                    assertEquals(200, s.response().status)
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun settingAdvertisedOnlyWhenEnabled() =
        serverTest {
            for (enabled in listOf(true, false)) {
                val (server, port) = h2TlsServer(configure = { webSockets { overHttp2 = enabled } }) { echo() }
                try {
                    h2(port) { c -> assertEquals(enabled, c.serverAllowsExtendedConnect) }
                    RawH2Client.connect(port).use { raw ->
                        raw.preface()
                        raw.await { it.type == RawFrame.SETTINGS }
                        assertEquals(if (enabled) 1L else null, assertNotNull(raw.serverSettings)[0x8])
                    }
                } finally {
                    server.stop(100, 500)
                }
            }
        }

    /** RFC 9220 section 3, as on HTTP/3: an Extended CONNECT for a protocol the engine does not serve gets 501. */
    @Test fun unknownProtocol501() =
        serverTest {
            val (server, port) = h2TlsServer { echo() }
            try {
                h2(port) { c ->
                    val s = c.connect(protocol = "webtransport-x")
                    assertEquals(501, s.response().status)
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun nonWebSocketRouteAnswersItsStatus() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing { }
                }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    assertEquals(404, s.response().status)
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9110 section 9.3.6: "Any 2xx (Successful) response indicates that the sender ... will switch to tunnel mode": a
     * route that is not a WebSocket one answering the CONNECT with a 2xx would make the client believe a WebSocket is open
     * that nobody accepted. It is answered 501 instead, as an unsupported `:protocol` is.
     */
    @Test fun negative_plainRouteDoesNotOpenATunnel() =
        serverTest {
            val (server, port) = h2TlsServer { routing { get("/ws") { call.respondText("not a websocket") } } }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    assertEquals(501, s.response().status)
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 8441 section 5: Sec-WebSocket-Version is "used in the CONNECT request ... as defined in [RFC6455]"; RFC 6455
     * section 4.2.1 requires a version of 13 (otherwise the server "MUST stop processing the client's handshake and
     * return an HTTP response with an appropriate error code (such as 400 Bad Request)"), and section 4.2.2 answers a
     * version the server does not understand with "an appropriate HTTP error code (such as 426 Upgrade Required) and a
     * |Sec-WebSocket-Version| header field indicating the version(s) the server is capable of understanding". The code is
     * 400 for every case, with `sec-websocket-version: 13`: a 426 needs Upgrade, which HTTP/2 has not.
     */
    @Test fun negative_versionOtherThan13IsRefused() =
        serverTest {
            val reached = CompletableDeferred<Unit>()
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing { webSocket("/ws") { reached.complete(Unit) } }
                }
            try {
                h2(port) { c ->
                    // RFC 9110 section 15.5.22: a 426 MUST carry Upgrade, which HTTP/2 forbids (RFC 9113 section 8.2.2): 400
                    val cases =
                        listOf(
                            emptyList(),
                            listOf("sec-websocket-version" to "8"),
                            listOf("sec-websocket-version" to "13", "sec-websocket-version" to "13"),
                        )
                    for (fields in cases) {
                        val s = c.connect(fields = fields)
                        val head = s.response()
                        assertEquals(400, head.status, "$fields")
                        assertEquals(listOf("13"), head.fields.filter { it.first == "sec-websocket-version" }.map { it.second })
                        assertTrue(head.fields.none { it.first == "upgrade" })
                        s.release()
                    }
                }
                assertTrue(!reached.isCompleted, "the route never ran")
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An Extended CONNECT answer is the start of a tunnel, not a response of the origin's resources: the engine's `Alt-Svc`
     * (RFC 7838) goes on neither as a field of the 200 nor as an ALTSVC frame (type 0xa) on its stream, as on HTTP/3, where
     * WebSocket answers carry no engine `Alt-Svc` either. With HTTP/3 served, the same connection's plain GET gets the frame,
     * so advertising is on.
     */
    @Test fun negative_webSocketAnswerCarriesNoAltSvc() =
        h3ServerTest {
            val (server, port) =
                h2TlsServer(configure = { http3 { enabled = true } }) {
                    echo()
                    routing { get("/") { call.respondText("ok") } }
                }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    val head = s.response()
                    assertEquals(200, head.status)
                    assertTrue(head.fields.none { it.first == "alt-svc" }, "${head.fields}")
                    s.cancel()
                }
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect(), endStream = false)
                    val upToTheAnswer = ArrayList<RawFrame>()
                    raw.await {
                        upToTheAnswer += it
                        it.stream == 1 && it.type == RawFrame.HEADERS
                    }
                    assertTrue(upToTheAnswer.none { it.type == 0xa }, "no ALTSVC before the 200: $upToTheAnswer")
                    raw.headers(3, RawH2Client.get("/"), endStream = true)
                    val upToTheGet = ArrayList<RawFrame>()
                    raw.await {
                        upToTheGet += it
                        it.stream == 3 && it.type == RawFrame.HEADERS
                    }
                    assertTrue(upToTheGet.none { it.type == 0xa && it.stream == 1 }, "none on the WebSocket stream: $upToTheGet")
                    assertTrue(upToTheGet.any { it.type == 0xa && it.stream == 3 }, "the plain GET gets it: $upToTheGet")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** With `webSockets { overHttp2 = false }` no SETTINGS_ENABLE_CONNECT_PROTOCOL is sent, so `:protocol` makes the request malformed. */
    @Test fun negative_extendedConnectRefusedWhenDisabled() =
        serverTest {
            val (server, port) = h2TlsServer(configure = { webSockets { overHttp2 = false } }) { echo() }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect(), endStream = false)
                    val rst = assertNotNull(raw.await { it.stream == 1 })
                    assertEquals(RawFrame.RST_STREAM, rst.type)
                    assertEquals(Http2ErrorCode.PROTOCOL_ERROR.code, rst.errorCode)
                    assertNull(assertNotNull(raw.serverSettings)[0x8], "SETTINGS_ENABLE_CONNECT_PROTOCOL is not sent")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9113 section 8.5: after the initial HEADERS only DATA go on the stream, and anything else "MUST be treated as a
     * stream error (Section 5.4.2) if received": a client's HEADERS (trailers) on its WebSocket stream resets it with
     * PROTOCOL_ERROR, and the session ends; the connection stays.
     */
    @Test fun negative_headersOnAWebSocketStreamAreAStreamError() =
        serverTest {
            val started = CompletableDeferred<Unit>()
            val ended = CompletableDeferred<Unit>()
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing {
                        webSocket("/ws") {
                            started.complete(Unit)
                            try {
                                for (frame in incoming) { }
                            } finally {
                                ended.complete(Unit)
                            }
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect(), endStream = false)
                    assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    raw.headers(1, listOf("x-trailer" to "1"), endStream = true)
                    val rst = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.RST_STREAM })
                    assertEquals(Http2ErrorCode.PROTOCOL_ERROR.code, rst.errorCode)
                    // the stream is done on the server: its call ended and released it. Ktor runs the route's handler only
                    // if its session was still alive when the handler's coroutine started: a stream that failed before
                    // (the HEADERS crossed the upgrade) cancels the session first, and the handler never runs
                    withTimeout(10.seconds) {
                        server.engine.h2Live
                            .live()
                            .single()
                            .openRequests
                            .first { it == 0 }
                    }
                    if (started.isCompleted) withTimeout(10.seconds) { ended.await() }
                    raw.headers(3, RawH2Client.get("/"), endStream = true)
                    assertNotNull(raw.await { it.stream == 3 && it.type == RawFrame.HEADERS }, "the connection goes on")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 8441 section 5: a RST_STREAM (CANCEL) is the TCP reset of RFC 6455: the server's session ends, nothing escapes. */
    @Test fun peerResetEndsTheSession() =
        serverTest {
            val log = CapturedLog()
            val started = CompletableDeferred<Unit>()
            val ended = CompletableDeferred<Unit>()
            val calls = EndedCalls()
            val (server, port) =
                h2TlsServer(configure = { observability { eventListener = calls.listener } }, log = log) {
                    install(WebSockets)
                    routing {
                        webSocket("/ws") {
                            started.complete(Unit)
                            try {
                                for (frame in incoming) { }
                            } finally {
                                ended.complete(Unit)
                            }
                        }
                    }
                }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    withTimeout(10.seconds) { started.await() }
                    s.cancel()
                    withTimeout(10.seconds) { ended.await() }
                    s.release()
                }
                // the handler's finally comes before what Ktor and the call phase log: read once the call ended
                calls.await(1)
                assertTrue(log.lines.all { it.level == "ERROR" && "Websocket handler failed" in it.message }, "${log.lines}")
            } finally {
                server.stop(100, 500)
            }
        }

    /** Ktor's writer closes the output right after a server Close frame; the client's Close still arrives. */
    @Test fun serverInitiatedCloseReceivesClientReason() =
        serverTest {
            val reply = CompletableDeferred<CloseReason?>()
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing {
                        webSocketRaw("/ws") {
                            outgoing.send(Frame.Close(CloseReason(CloseReason.Codes.GOING_AWAY, "server bye")))
                            reply.complete((incoming.receiveCatching().getOrNull() as? Frame.Close)?.readReason())
                        }
                    }
                }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    coroutineScopeWithJob { scope ->
                        val (ws, _) = scope.session(s)
                        assertEquals("server bye", (ws.incoming.receive() as Frame.Close).readReason()?.message)
                        ws.outgoing.send(Frame.Close(CloseReason(CloseReason.Codes.NORMAL, "client bye")))
                        assertEquals(CloseReason(CloseReason.Codes.NORMAL, "client bye"), withTimeout(5.seconds) { reply.await() })
                    }
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The frames are checked against the extensions the handshake negotiated (RFC 6455 section 5.2), as over HTTP/1.1 and
     * HTTP/3: RSV1 without an extension fails the connection with a Close frame with code 1002.
     */
    @Test fun negative_rsv1WithoutNegotiationClosesWith1002() =
        serverTest {
            val (server, port) = h2TlsServer { echo() }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    val out = ByteChannel()
                    coroutineScopeWithJob { scope ->
                        scope.launch { runCatching { s.sendBody(out, stallMillis = null) { error("no stall") } } }
                        out.writeFully(byteArrayOf(0xC1.toByte(), 0x80.toByte(), 1, 2, 3, 4))
                        out.flush()
                        val head = withTimeout(10.seconds) { s.body.readByteArray(4) }
                        assertEquals(0x88.toByte(), head[0], "a Close frame")
                        assertEquals(1002, ((head[2].toInt() and 0xff) shl 8) or (head[3].toInt() and 0xff))
                        out.flushAndClose()
                    }
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A call cancelled while its upgrade runs, with an upgrade that never ends by itself: the stream is reset with CANCEL
     * (RFC 8441 section 5: "RST exceptions are represented with the RST_STREAM frame ... with the CANCEL error code"),
     * never left open both ways.
     */
    @Test fun cancelledUpgradeResetsItsStreamWithCancel() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/ws") {
                            val callJob = call.coroutineContext.job
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job {
                                        callJob.cancel()
                                        return Job()
                                    }
                                },
                            )
                        }
                    }
                }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    // the reset may overtake the 200 the client reads (both are queued), so the head itself may fail with it
                    val failure =
                        withTimeout(10.seconds) {
                            assertFailsWith<Http2Exception.StreamReset> {
                                s.response()
                                val b = ByteArray(1024)
                                while (s.body.readAvailable(b, 0, b.size) >= 0) { }
                            }
                        }
                    assertEquals(Http2ErrorCode.CANCEL, failure.code)
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 8441 section 5: "Orderly TCP-level closures are represented as END_STREAM flags": after the server's Close and
     * END_STREAM it waits for the client's END_STREAM, and the stream closes with both flags and no RST_STREAM (before,
     * releasing the stream at once sent RST_STREAM NO_ERROR ahead of the client's END_STREAM).
     */
    @Test fun negative_orderlyCloseSendsNoReset() =
        serverTest {
            // an upgrade that ends its session at once (its Close, then its output closed), not reading the client's side
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/ws") {
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job =
                                        CoroutineScope(engineContext).launch {
                                            output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                                            output.flushAndClose()
                                        }
                                },
                            )
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect(), endStream = false)
                    assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    // a masked Close 1000 (key 1, 2, 3, 4)
                    raw.data(1, byteArrayOf(0x88.toByte(), 0x82.toByte(), 1, 2, 3, 4, 0x02, 0xEA.toByte()), endStream = false)
                    val seen = ArrayList<RawFrame>()
                    assertNotNull(
                        raw.await {
                            seen += it
                            it.stream == 1 && it.type == RawFrame.DATA && it.endStream
                        },
                    )
                    // the client's END_STREAM is late: a GET round trip first, during which the server must not reset the stream
                    raw.headers(3, RawH2Client.get("/"), endStream = true)
                    assertNotNull(
                        raw.await {
                            seen += it
                            it.stream == 3 && it.type == RawFrame.HEADERS
                        },
                    )
                    assertTrue(seen.none { it.stream == 1 && it.type == RawFrame.RST_STREAM }, "$seen")
                    raw.data(1, ByteArray(0), endStream = true)
                    raw.headers(5, RawH2Client.get("/"), endStream = true)
                    assertNotNull(
                        raw.await {
                            seen += it
                            it.stream == 5 && it.type == RawFrame.HEADERS
                        },
                    )
                    assertTrue(seen.none { it.stream == 1 && it.type == RawFrame.RST_STREAM }, "$seen")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A stop with a long grace period while a session that ended in order waits for its client's END_STREAM (the close wait,
     * 5 s): the stop does not spend its grace period on it. The client, which never ends its side, is stopped at once
     * (RST_STREAM NO_ERROR after the server's END_STREAM, as after the close wait, RFC 9113 section 8.1, sent before the
     * stream counts as done, so it comes ahead of the connection's end) and the stop is over well within the close wait.
     * Before, the stop waited it out.
     */
    @Test fun negative_stopEndsTheWaitForTheClientsEndStream() =
        serverTest {
            val (server, port) = h2TlsServer { echo() }
            var stopped = false
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect(), endStream = false)
                    assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    // a masked Close 1000 (key 1, 2, 3, 4); the server answers with its Close and END_STREAM
                    raw.data(1, byteArrayOf(0x88.toByte(), 0x82.toByte(), 1, 2, 3, 4, 0x02, 0xEA.toByte()), endStream = false)
                    assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.DATA && it.endStream })
                    // the client never ends its side: the server waits for it (no reset within a while) ...
                    assertNull(
                        kotlinx.coroutines.withTimeoutOrNull(300.milliseconds) {
                            raw.await {
                                it.stream == 1 &&
                                    it.type == RawFrame.RST_STREAM
                            }
                        },
                    )
                    // ... until the server stops
                    val started =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    kotlinx.coroutines.coroutineScope {
                        val stop = launch(Dispatchers.IO) { server.stop(10_000, 20_000) }
                        // to the connection's end, the PING of the two-step GOAWAY answered (RFC 9113 section 6.8)
                        var reset: RawFrame? = null
                        withTimeout(10.seconds) {
                            while (true) {
                                val f = raw.readFrame() ?: break
                                if (f.type == RawFrame.PING &&
                                    f.flags and 1 == 0
                                ) {
                                    raw.write(RawH2Client.frame(RawFrame.PING, 1, 0, f.payload))
                                }
                                if (f.stream == 1 && f.type == RawFrame.RST_STREAM) reset = f
                            }
                        }
                        assertEquals(Http2ErrorCode.NO_ERROR.code, assertNotNull(reset).errorCode)
                        withTimeout(10.seconds) { stop.join() }
                    }
                    stopped = true
                    val took = started.elapsedNow()
                    assertTrue(took < 3.seconds, "the stop took $took, the close wait is 5 s")
                }
            } finally {
                if (!stopped) server.stop(100, 500)
            }
        }

    /**
     * The server's Close first, then a client that Pings and never answers the Close: the server holds its end of the stream
     * for Pongs (RFC 6455 section 5.5.2: Pongs are owed until the peer's Close), up to its close wait (5 s). A stop with a
     * long grace period lets that hold go at once, in order: the Pongs came while it was held, then the server's
     * END_STREAM, and the stop is over well within the close wait. Before, the held end ignored the stop.
     */
    @Test fun negative_stopReleasesTheEndHeldForPongs() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing { webSocket("/bye") { close(CloseReason(CloseReason.Codes.NORMAL, "bye")) } }
                }
            var stopped = false
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect("/bye"), endStream = false)
                    assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.DATA }, "the server's Close")
                    // a masked Ping (key 1, 2, 3, 4, payload "p"): its Pong comes while the end is held, no END_STREAM yet
                    raw.data(1, byteArrayOf(0x89.toByte(), 0x81.toByte(), 1, 2, 3, 4, ('p'.code xor 1).toByte()), endStream = false)
                    val pong = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.DATA })
                    assertEquals(0x8A, pong.payload[0].toInt() and 0xff, "a Pong after the server's Close")
                    assertTrue(!pong.endStream, "the end is held")
                    val started =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    kotlinx.coroutines.coroutineScope {
                        val stop = launch(Dispatchers.IO) { server.stop(10_000, 20_000) }
                        var endStream = false
                        withTimeout(10.seconds) {
                            while (true) {
                                val f = raw.readFrame() ?: break
                                if (f.type == RawFrame.PING &&
                                    f.flags and 1 == 0
                                ) {
                                    raw.write(RawH2Client.frame(RawFrame.PING, 1, 0, f.payload))
                                }
                                if (f.stream == 1 && f.endStream) endStream = true
                            }
                        }
                        assertTrue(endStream, "the held end went in order: END_STREAM")
                        withTimeout(10.seconds) { stop.join() }
                    }
                    stopped = true
                    val took = started.elapsedNow()
                    assertTrue(took < 3.seconds, "the stop took $took, the close wait is 5 s")
                }
            } finally {
                if (!stopped) server.stop(100, 500)
            }
        }

    /**
     * A call cancelled while the server's end is held for Pongs (the server's Close went first, RFC 6455 section 5.5.2)
     * resets the stream with CANCEL at once (RFC 8441 section 5: "RST exceptions are represented with the RST_STREAM
     * frame ... with the CANCEL error code"), not after the close wait (5 s), and the session's permessage-deflate state
     * is freed. Before, the cancellation ended the engine's wait for the held end and skipped the rest of its cleanup:
     * the frame guard was not stopped and the extension's zlib state was never freed. The CANCEL assertion passed before
     * too (the stream's release resets an unfinished stream with CANCEL); the deflate check is what catches the regression.
     */
    @Test fun negative_callCancelledWhileItsEndIsHeldResetsWithCancelAndFreesTheSession() =
        serverTest {
            val session = kotlinx.coroutines.CompletableDeferred<Pair<Job, io.kuicksilver.ktor.network.websocket.PerMessageDeflate>>()
            val (server, port) =
                h2TlsServer {
                    install(WebSockets) { extensions { install(io.kuicksilver.ktor.network.websocket.PerMessageDeflate) } }
                    routing {
                        webSocket("/held") {
                            val deflate = assertNotNull(call.attributes.perMessageDeflate(), "permessage-deflate negotiated")
                            session.complete(call.coroutineContext.job to deflate)
                            close(CloseReason(CloseReason.Codes.NORMAL, "bye"))
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect("/held") + ("sec-websocket-extensions" to "permessage-deflate"), endStream = false)
                    assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.HEADERS })
                    val close = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.DATA }, "the server's Close")
                    assertEquals(0x88, close.payload[0].toInt() and 0xff)
                    assertTrue(!close.endStream, "the end is held for the client's Close")
                    // the client holds its Close back; the call is cancelled meanwhile
                    val (callJob, deflate) = withTimeout(5.seconds) { session.await() }
                    callJob.cancel()
                    val reset = raw.await(3.seconds) { it.stream == 1 && (it.type == RawFrame.RST_STREAM || it.endStream) }
                    assertEquals(RawFrame.RST_STREAM, assertNotNull(reset).type, "the stream is reset, not ended in order")
                    assertEquals(Http2ErrorCode.CANCEL.code, reset.errorCode)
                    // once the call is over the session's state was freed: a frame it would compress fails (PerMessageDeflate.dispose)
                    withTimeout(3.seconds) { callJob.join() }
                    val compressed = runCatching { deflate.processOutgoingFrame(Frame.Binary(true, ByteArray(4096))) }
                    assertIs<IllegalStateException>(compressed.exceptionOrNull(), "the extension was not freed")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An upgrade that failed (its [OutgoingContent.ProtocolUpgrade.upgrade] threw, not a cancellation) is no orderly end
     * of the tunnel: the stream is reset with CANCEL (RFC 8441 section 5), not ended with END_STREAM. Before, the engine
     * ended it in order and waited the close wait for the client's END_STREAM.
     */
    @Test fun negative_h2FailedUpgradeResetsWithCancel() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/fail") {
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job = throw IllegalStateException("the upgrade failed")
                                },
                            )
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, extendedConnect("/fail"), endStream = false)
                    // the 200 the engine queued before the upgrade failed may be dropped by the reset that follows it (RFC 9113
                    // section 6.4: a reset ends the stream at once; frames queued behind nothing are not owed): either comes first
                    val first =
                        raw.await { it.stream == 1 && (it.type == RawFrame.HEADERS || it.type == RawFrame.RST_STREAM) }
                    val end =
                        if (first?.type == RawFrame.RST_STREAM) {
                            first
                        } else {
                            assertNotNull(first, "neither the response nor a reset within 10 s")
                            raw.await(3.seconds) { it.stream == 1 && (it.type == RawFrame.RST_STREAM || it.endStream) }
                        }
                    assertEquals(RawFrame.RST_STREAM, assertNotNull(end, "no end within 3 s").type, "reset, not END_STREAM")
                    assertEquals(Http2ErrorCode.CANCEL.code, end.errorCode)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A connection that carries only a WebSocket is in use: the stream counts as an open request, which the idle close
     * (`tcp { idleTimeout }`) waits to be 0, and the WebSocket keeps it until the session ends; then the connection is idle.
     * Two connections without a request, opened after the session one behind the other, tell when the idle time is over:
     * each gets its GOAWAY, and the older one with the session still has none.
     */
    @Test fun aConnectionCarryingAWebSocketIsNotIdle() =
        serverTest {
            // room for a slow host to get to the CONNECT
            val (server, port) = h2TlsServer(configure = { tcp { idleTimeout = 3.seconds } }) { echo() }
            val goAway = CompletableDeferred<Unit>()
            var client: H2ClientConnection? = null
            try {
                h2(port, onChange = { if (client?.goAwayCode != null) goAway.complete(Unit) }) { c ->
                    client = c
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    val conn =
                        server.engine.h2Live
                            .live()
                            .single()
                    assertEquals(1, conn.openRequests.value)
                    coroutineScopeWithJob { scope ->
                        val (ws, _) = scope.session(s)
                        repeat(2) {
                            RawH2Client.connect(port).use { raw ->
                                raw.preface()
                                assertNotNull(raw.await(within = 15.seconds) { it.type == RawFrame.GOAWAY }, "an idle connection's GOAWAY")
                            }
                        }
                        // the echo is behind whatever the server sent before it
                        ws.outgoing.send(Frame.Text("a"))
                        assertEquals("HTTP/2:a", (withTimeout(10.seconds) { ws.incoming.receive() } as Frame.Text).readText())
                        assertNull(c.goAwayCode, "GOAWAY under an open WebSocket")
                        ws.outgoing.send(Frame.Close(CloseReason(CloseReason.Codes.NORMAL, "bye")))
                        assertIs<Frame.Close>(withTimeout(10.seconds) { ws.incoming.receive() })
                    }
                    withTimeout(10.seconds) { conn.openRequests.first { it == 0 } }
                    s.release()
                    withTimeout(15.seconds) { goAway.await() }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A graceful stop sends GOAWAY (RFC 9113 section 6.8) and lets the open session go on within the grace period: new
     * streams are refused, the WebSocket still echoes until it closes.
     */
    @Test fun gracefulStopLeavesAnOpenSessionRunning() =
        serverTest {
            val (server, port) = h2TlsServer { echo() }
            var stopped: kotlinx.coroutines.Job? = null
            val goAway = CompletableDeferred<Unit>()
            var conn: H2ClientConnection? = null
            try {
                h2(port, onChange = { if (conn?.goAwayCode != null) goAway.complete(Unit) }) { c ->
                    conn = c
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    coroutineScopeWithJob { scope ->
                        val (ws, _) = scope.session(s)
                        ws.outgoing.send(Frame.Text("a"))
                        assertEquals("HTTP/2:a", (ws.incoming.receive() as Frame.Text).readText())
                        val stop = scope.launch(Dispatchers.IO) { server.stop(10_000, 20_000) }
                        stopped = stop
                        withTimeout(10.seconds) { goAway.await() }
                        assertTrue(!c.isUsable)
                        ws.outgoing.send(Frame.Text("b"))
                        assertEquals("HTTP/2:b", (ws.incoming.receive() as Frame.Text).readText())
                        ws.outgoing.send(Frame.Close(CloseReason(CloseReason.Codes.NORMAL, "bye")))
                        assertIs<Frame.Close>(ws.incoming.receive())
                        withTimeout(15.seconds) { stop.join() }
                    }
                    s.release()
                }
            } finally {
                if (stopped == null) server.stop(100, 500)
            }
        }

    /** permessage-deflate (RFC 7692) negotiated over HTTP/2 between our two engines; a compressible message both ways. */
    @Test fun perMessageDeflateOverH2() =
        serverTest {
            val offered = CompletableDeferred<String?>()
            val (server, port) =
                h2TlsServer {
                    install(WebSockets) { extensions { install(io.kuicksilver.ktor.network.websocket.PerMessageDeflate) } }
                    routing {
                        webSocket("/ws") {
                            offered.complete(call.request.headers["sec-websocket-extensions"])
                            for (frame in incoming) if (frame is Frame.Text) send(Frame.Text(frame.readText().uppercase()))
                        }
                    }
                }
            try {
                io.ktor.client
                    .HttpClient(io.kuicksilver.ktor.client.Kuicksilver) {
                        install(io.ktor.client.plugins.websocket.WebSockets) {
                            extensions { install(io.kuicksilver.ktor.network.websocket.PerMessageDeflate) }
                        }
                        engine {
                            tls {
                                trust =
                                    io.kuicksilver.tls.TrustConfig
                                        .AnchoredCa(listOf(io.kuicksilver.tls.Certificate(TestCerts.testCa)))
                            }
                            http3 { enabled = false }
                        }
                    }.use { c ->
                        c.clientGet("https://127.0.0.1:$port/")
                        val text = "compressible ".repeat(20_000)
                        withTimeout(20.seconds) {
                            c.clientWebSocket("wss://127.0.0.1:$port/ws") {
                                assertEquals(io.ktor.http.HttpProtocolVersion.HTTP_2_0, call.response.version)
                                assertTrue("permessage-deflate" in call.response.headers["sec-websocket-extensions"].orEmpty())
                                send(Frame.Text(text))
                                assertEquals(text.uppercase(), (incoming.receive() as Frame.Text).readText())
                            }
                        }
                        assertTrue("permessage-deflate" in withTimeout(5.seconds) { offered.await() }.orEmpty())
                    }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A client whose stream receive window stays at 64 KiB (no auto-tuning): the server can be ahead of it by that much. */
    private val smallWindow =
        http2Settings {
            initialStreamWindow = 65_536
            maxStreamWindow = 65_536
        }

    /**
     * A route that sends [total] bytes in 16 KiB binary frames, then a text "done", counting into [sent] what the
     * session took; its outgoing channel holds one frame, so `send` suspends once everything below it is full: the
     * stream's window (the client's credit), then the engine's channel in front of it.
     */
    private fun Application.sender(
        total: Int,
        sent: kotlinx.coroutines.flow.MutableStateFlow<Long>,
        done: CompletableDeferred<Throwable?>,
    ) {
        install(WebSockets) { channels { outgoing = bounded(1, io.ktor.websocket.ChannelOverflow.SUSPEND) } }
        routing {
            webSocket("/ws") {
                try {
                    var n = 0
                    while (n < total) {
                        send(Frame.Binary(true, ByteArray(16_384) { (n + it).toByte() }))
                        n += 16_384
                        sent.value = n.toLong()
                    }
                    send(Frame.Text("done"))
                    done.complete(null)
                } catch (e: Throwable) {
                    done.complete(e)
                    throw e
                }
            }
        }
    }

    /**
     * The engine's own buffering, without Ktor's session between (whose channels and serializer hold frames of their own,
     * as the application configures them): an upgrade that writes [total] bytes as 16 KiB binary frames straight into the
     * engine's output, flushing each, counting into [sent] what each flush let through.
     */
    private fun Application.rawSender(
        total: Int,
        sent: kotlinx.coroutines.flow.MutableStateFlow<Long>,
        done: CompletableDeferred<Throwable?>,
    ) {
        install(WebSockets)
        routing {
            get("/ws") {
                call.respond(
                    object : OutgoingContent.ProtocolUpgrade() {
                        override suspend fun upgrade(
                            input: ByteReadChannel,
                            output: ByteWriteChannel,
                            engineContext: CoroutineContext,
                            userContext: CoroutineContext,
                        ): Job =
                            CoroutineScope(engineContext).launch {
                                try {
                                    var n = 0L
                                    while (n < total) {
                                        // FIN, binary, a 16-bit length of 16 384, unmasked (a server's frame)
                                        output.writeFully(byteArrayOf(0x82.toByte(), 126, 0x40, 0x00))
                                        output.writeFully(ByteArray(16_384))
                                        output.flush()
                                        n += 16_384 + 4
                                        sent.value = n
                                    }
                                    done.complete(null)
                                } catch (e: Throwable) {
                                    done.complete(e)
                                }
                            }
                    },
                )
            }
        }
    }

    /**
     * Backpressure from the client to the server (RFC 9113 section 5.2): a client that reads nothing gives no credit, so
     * at most its stream window (64 KiB) reaches it and the upgrade's writer is held once it is 64 KiB more ahead of the
     * stream (`H2StreamOutput.DEFAULT_LIMIT`): it never gets near the 4 MiB it wants to send. After the send-stall deadline
     * without window (here 300 ms, `sendStallTimeoutForTest`) the stream is reset with CANCEL and the session fails
     * (docs/guide/realtime.md, "WebSockets over HTTP/2").
     */
    @Test fun negative_clientThatStopsReadingStallsTheServerUntilTheDeadline() =
        serverTest {
            val sent =
                kotlinx.coroutines.flow
                    .MutableStateFlow(0L)
            val done = CompletableDeferred<Throwable?>()
            val total = 4 * 1024 * 1024
            val (server, port) =
                h2TlsServer(configure = { sendStallTimeoutForTest = 300.milliseconds }) { rawSender(total, sent, done) }
            try {
                h2(port, settings = smallWindow) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    // nothing is read until the server gave up on the stream: its END_STREAM never comes, its reset does
                    assertEquals(false, withTimeout(15.seconds) { s.awaitServerEnd() })
                    val failure = withTimeout(10.seconds) { done.await() }
                    assertNotNull(failure, "the session cannot have sent everything: it failed with the stream")
                    // what the engine can have taken from the upgrade's writer: the client's window (64 KiB) on the stream,
                    // the engine's lead over the stream (H2StreamOutput.DEFAULT_LIMIT), the frame whose flush went past that lead and
                    // the piece the engine was handing to the stream when the window ran out. Before, a Ktor ByteChannel stood
                    // in front of the stream and took up to about 3 MiB (2.7 MB seen on Android, 2.0 MB on the JVM)
                    val frame = 16_384L + 4
                    val bound = 65_536L + io.kuicksilver.http2.runtime.H2StreamOutput.DEFAULT_LIMIT + 2 * frame
                    println("server WebSocket over HTTP/2 stalled after ${sent.value} bytes (bound $bound)")
                    assertTrue(sent.value <= bound, "the session stopped at the window and the engine's lead: ${sent.value} > $bound")
                    // what reached the client is within the window it granted (it reads only now)
                    var read = 0L
                    val reset =
                        assertFailsWith<Http2Exception.StreamReset> {
                            val b = ByteArray(16_384)
                            while (true) {
                                val n = s.body.readAvailable(b, 0, b.size)
                                if (n < 0) break
                                read += n
                            }
                        }
                    assertEquals(Http2ErrorCode.CANCEL, reset.code)
                    assertTrue(read <= 65_536, "read $read")
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The same stall with a sender that is late to see its stream fail (the slow Android emulator's order, CI 16): the
     * send-stall deadline fails the stream, whose failed input releases the lead (as the client's Close does), and the
     * engine's reactions to the failure (the hand-over coroutine's, the call's end) are held until the session's writer
     * has ended. Before, the released writer's flushes returned
     * while the output did not know of the failure yet, and it ran on unbounded (557 192 bytes against a bound of 163 848
     * on the emulator; here all of [total]); now the stream's failure fails its next flush.
     */
    @Test fun negative_aSenderLateToSeeItsStreamFailDoesNotReleaseTheWriter() =
        serverTest {
            val sent =
                kotlinx.coroutines.flow
                    .MutableStateFlow(0L)
            val done = CompletableDeferred<Throwable?>()
            val total = 4 * 1024 * 1024
            io.kuicksilver.ktor.server.h2.h2WebSocketEngineLateForTest = { done.await() }
            try {
                val (server, port) =
                    h2TlsServer(configure = { sendStallTimeoutForTest = 300.milliseconds }) { rawSender(total, sent, done) }
                try {
                    h2(port, settings = smallWindow) { c ->
                        val s = c.connect()
                        assertEquals(200, s.response().status)
                        val failure = withTimeout(15.seconds) { done.await() }
                        assertNotNull(failure, "the writer ran past its failed stream to the end (${sent.value} bytes)")
                        val frame = 16_384L + 4
                        val bound = 65_536L + io.kuicksilver.http2.runtime.H2StreamOutput.DEFAULT_LIMIT + 2 * frame
                        assertTrue(sent.value <= bound, "the writer ran past its failed stream: ${sent.value} > $bound")
                        s.release()
                    }
                } finally {
                    server.stop(100, 500)
                }
            } finally {
                io.kuicksilver.ktor.server.h2.h2WebSocketEngineLateForTest = null
            }
        }

    /**
     * The server's own Close releases its writer's lead, as the client's does: an upgrade that writes a frame far beyond
     * the client's window and the lead (300 000 bytes) and its Close, then flushes, is not held in that flush while the
     * client reads nothing; the rest is bounded by the send-stall deadline (60 s here, so it plays no part). Before, the
     * flush waited for the client's window until that deadline.
     */
    @Test fun negative_serversOwnCloseReleasesTheLead() =
        serverTest {
            val flushed = CompletableDeferred<Throwable?>()
            val (server, port) =
                h2TlsServer(configure = { sendStallTimeoutForTest = 60.seconds }) {
                    install(WebSockets)
                    routing {
                        get("/ws") {
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job =
                                        CoroutineScope(engineContext).launch {
                                            try {
                                                val size = 300_000
                                                // FIN, binary, a 64-bit length, unmasked (a server's frame)
                                                val header = ByteArray(10)
                                                header[0] = 0x82.toByte()
                                                header[1] = 127
                                                for (i in 0 until 8) header[9 - i] = (size.toLong() ushr (8 * i)).toByte()
                                                output.writeFully(header)
                                                output.writeFully(ByteArray(size))
                                                // Close 1000
                                                output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                                                output.flush()
                                                flushed.complete(null)
                                                output.flushAndClose()
                                            } catch (e: Throwable) {
                                                flushed.complete(e)
                                            }
                                        }
                                },
                            )
                        }
                    }
                }
            try {
                h2(port, settings = smallWindow) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    // nothing is read: the client's window stays at 64 KiB
                    assertNull(withTimeout(10.seconds) { flushed.await() }, "the flush after the Close returned")
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The client's Close releases the server's writer too, as the server's Close releases the client's: a client that sends
     * its Close and then reads nothing more leaves the server's writer held at the lead behind its own frames, and the
     * session must still be able to write its Close reply (RFC 6455 section 5.5.1) without waiting for a window the client
     * may never open again. Here an upgrade's writer is held in a flush (300 000 bytes, a 64 KiB window, nothing read);
     * the client's Close arrives and the flush returns, long before the send-stall deadline (60 s). Before, it waited for
     * the window until that deadline.
     */
    @Test fun negative_clientsCloseReleasesTheServersLead() =
        serverTest {
            val held = CompletableDeferred<Unit>()
            val released = CompletableDeferred<Throwable?>()
            val (server, port) =
                h2TlsServer(configure = { sendStallTimeoutForTest = 60.seconds }) {
                    install(WebSockets)
                    routing {
                        get("/ws") {
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job =
                                        CoroutineScope(engineContext).launch {
                                            // the input is read along (the engine's guard sees the client's Close there)
                                            launch { runCatching { input.readByteArray(4) } }
                                            try {
                                                val size = 300_000
                                                val header = ByteArray(10)
                                                header[0] = 0x82.toByte()
                                                header[1] = 127
                                                for (i in 0 until 8) header[9 - i] = (size.toLong() ushr (8 * i)).toByte()
                                                output.writeFully(header)
                                                output.writeFully(ByteArray(size))
                                                held.complete(Unit)
                                                output.flush()
                                                released.complete(null)
                                                output.flushAndClose()
                                            } catch (e: Throwable) {
                                                released.complete(e)
                                            }
                                        }
                                },
                            )
                        }
                    }
                }
            try {
                h2(port, settings = smallWindow) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    withTimeout(10.seconds) { held.await() }
                    assertTrue(!released.isCompleted, "300 000 bytes cannot pass a 64 KiB window and the lead unread")
                    // the client's Close 1000 (masked with a zero key), and nothing read from here on
                    val close = byteArrayOf(0x88.toByte(), 0x82.toByte(), 0, 0, 0, 0, 0x03, 0xE8.toByte())
                    coroutineScopeWithJob { scope ->
                        scope.launch {
                            runCatching {
                                s.sendBody(
                                    ByteReadChannel(close),
                                    end = false,
                                    stallMillis = null,
                                ) { error("no stall") }
                            }
                        }
                        assertNull(withTimeout(10.seconds) { released.await() }, "the server's flush returned at the client's Close")
                    }
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * After the client's Close the server may finish the message it is sending (RFC 6455 sections 1.4 and 7.1.2) but
     * starts no new one: an upgrade that keeps writing new messages after the client's Close has them discarded by the
     * engine's output guard, the message in progress completes, and the server's Close still goes out. This bounds what
     * such an upgrade can write once its writer is no longer held at the lead.
     */
    @Test fun negative_newMessagesAfterTheClientsCloseAreDiscarded() =
        serverTest {
            val writerDone = CompletableDeferred<Throwable?>()
            val (server, port) =
                h2TlsServer {
                    install(WebSockets)
                    routing {
                        get("/ws") {
                            call.respond(
                                object : OutgoingContent.ProtocolUpgrade() {
                                    override suspend fun upgrade(
                                        input: ByteReadChannel,
                                        output: ByteWriteChannel,
                                        engineContext: CoroutineContext,
                                        userContext: CoroutineContext,
                                    ): Job =
                                        CoroutineScope(engineContext).launch {
                                            try {
                                                fun f(
                                                    b0: Int,
                                                    text: String,
                                                ) = byteArrayOf(b0.toByte(), text.length.toByte()) + text.encodeToByteArray()
                                                // a message in progress: its first fragment (binary, no FIN)
                                                output.writeFully(f(0x02, "first"))
                                                output.flush()
                                                // the client's Close is the first frame it sends
                                                assertEquals(0x88.toByte(), input.readByte())
                                                output.writeFully(f(0x80, "last")) // the message in progress ends
                                                output.writeFully(f(0x82, "new one")) // a new message: dropped
                                                output.writeFully(f(0x01, "new two")) // a new fragmented message: dropped
                                                output.writeFully(f(0x80, "its end")) // with its continuation
                                                output.writeFully(f(0x89, "ping")) // control frames pass
                                                output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                                                output.flushAndClose()
                                                writerDone.complete(null)
                                            } catch (e: Throwable) {
                                                writerDone.complete(e)
                                            }
                                        }
                                },
                            )
                        }
                    }
                }
            try {
                h2(port) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    // the first fragment arrives before the client closes
                    val first = ByteArray(7)
                    withTimeout(10.seconds) { s.body.readFully(first, 0, 7) }
                    val close = byteArrayOf(0x88.toByte(), 0x82.toByte(), 0, 0, 0, 0, 0x03, 0xE8.toByte())
                    coroutineScopeWithJob { scope ->
                        scope.launch {
                            runCatching {
                                s.sendBody(
                                    ByteReadChannel(close),
                                    end = false,
                                    stallMillis = null,
                                ) { error("no stall") }
                            }
                        }
                        assertNull(withTimeout(10.seconds) { writerDone.await() })
                        val rest = withTimeout(10.seconds) { s.body.readBuffer().readByteArray() }
                        val frames = ArrayList<Pair<Int, String>>()
                        var i = 0
                        while (i < rest.size) {
                            val n = rest[i + 1].toInt()
                            frames += (rest[i].toInt() and 0xff) to rest.decodeToString(i + 2, i + 2 + n)
                            i += 2 + n
                        }
                        assertEquals(0x02, first[0].toInt())
                        assertEquals("first", first.decodeToString(2, 7))
                        assertEquals(listOf(0x80 to "last", 0x89 to "ping"), frames.dropLast(1))
                        assertEquals(0x88, frames.last().first)
                    }
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The same backpressure, then the client reads: every byte arrives in order and the session ends, the server's window
     * reopened by the client's WINDOW_UPDATE frames as it consumes (4 MiB through a 64 KiB stream window). Until the
     * client reads the server cannot be done: 4 MiB is far beyond the window and the channels in front of it.
     */
    @Test fun backpressuredSessionResumesWhenTheClientReads() =
        serverTest {
            val sent =
                kotlinx.coroutines.flow
                    .MutableStateFlow(0L)
            val done = CompletableDeferred<Throwable?>()
            val total = 4 * 1024 * 1024
            val (server, port) = h2TlsServer { sender(total, sent, done) }
            try {
                h2(port, settings = smallWindow) { c ->
                    val s = c.connect()
                    assertEquals(200, s.response().status)
                    // the server is twice the window ahead of the client's reading (the window and the engine's lead): the rest
                    // waits for WINDOW_UPDATE
                    withTimeout(10.seconds) { sent.first { it >= 2L * 65_536 } }
                    assertTrue(!done.isCompleted, "4 MiB cannot have gone out without the client reading")
                    coroutineScopeWithJob { scope ->
                        val (ws, out) = scope.session(s)
                        var n = 0
                        while (n < total) {
                            val f = withTimeout(10.seconds) { ws.incoming.receive() } as Frame.Binary
                            assertEquals(16_384, f.data.size)
                            assertEquals((n + 100).toByte(), f.data[100], "in order, intact")
                            n += 16_384
                        }
                        assertEquals("done", (withTimeout(10.seconds) { ws.incoming.receive() } as Frame.Text).readText())
                        assertEquals(null, withTimeout(10.seconds) { done.await() })
                        out.flushAndClose()
                    }
                    s.release()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    private fun extendedConnect(path: String = "/ws"): List<Pair<String, String>> =
        listOf(
            ":method" to "CONNECT",
            ":protocol" to "websocket",
            ":scheme" to "https",
            ":authority" to "server.test",
            ":path" to path,
            "sec-websocket-version" to "13",
        )
}

/** Runs [block] with a scope whose coroutines are cancelled when it returns. */
private suspend fun <T> coroutineScopeWithJob(block: suspend (CoroutineScope) -> T): T {
    val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    try {
        return block(scope)
    } finally {
        scope.cancel()
    }
}
