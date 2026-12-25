// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.Url
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.install
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.websocket.webSocket
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.close
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.WebTransportCloseInfo
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.readString
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * The client's HTTP/3 kill switch (`http3 { http3Allowed }`) and `HttpClient.closeHttp3Connections()` (docs/guide/ktor.md,
 * "Turning HTTP/3 off remotely"). Calls that must go over HTTP/3 use `raceHeadStart = RaceHeadStart.NoRace`, so HTTP/1.1 never
 * wins a race on a fast loopback.
 */
class ClientKillSwitchTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Warnings of the engine logger, with their message. */
    private class Warnings : KuicksilverLogger {
        val lines = AtomicReference(emptyList<String>())

        override fun isEnabled(level: LogLevel): Boolean = level >= LogLevel.Warn

        override fun log(
            level: LogLevel,
            message: String,
            cause: Throwable?,
        ) {
            lines.update { it + message }
        }
    }

    private class Events : KuicksilverEventListener() {
        val reasons = AtomicReference(emptyList<ProtocolReason>())
        val altSvcUsed = AtomicInt(0)

        override fun protocolSelected(
            request: HttpRequestData,
            protocol: HttpProtocolVersion,
            reason: ProtocolReason,
        ) {
            reasons.update { it + reason }
        }

        override fun altSvcUsed(
            request: HttpRequestData,
            alternative: String,
        ) {
            altSvcUsed.addAndFetch(1)
        }
    }

    private val ok: io.ktor.server.application.Application.() -> Unit = { routing { get("/") { call.respondText("ok") } } }

    /** Switched off: the request goes over HTTP/1.1 for that reason, and the engine never even binds its UDP socket. */
    @Test fun disabledGoesOverTcpWithReason() =
        clientTest {
            val (server, port) = testServer(module = ok)
            val allowed = AtomicBoolean(false)
            val events = Events()
            try {
                testClient(Http3Discovery.Preferred, engine = {
                    http3 { this.allowed = { allowed.load() } }
                    observability { eventListener = events }
                }).use { c ->
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals("ok", r.bodyAsText())
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    val d = assertNotNull(r.kuicksilverDiagnostics)
                    assertEquals(ProtocolReason.Http3Disabled, d.reason)
                    assertEquals(FallbackReason.Http3Disabled, d.fallback)
                    assertEquals(listOf(ProtocolReason.Http3Disabled), events.reasons.load())
                    assertFalse((c.engine as KuicksilverEngine).h3.endpointBoundForTest, "no UDP socket, so no datagram, while disabled")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Alt-Svc is learned while HTTP/3 is off: switched on again, the next call goes straight to the alternative. */
    @Test fun reEnableUsesLearnedAltSvc() =
        h3Test {
            val (server, port) = testServer(module = ok)
            val allowed = AtomicBoolean(false)
            val events = Events()
            try {
                testClient(Http3Discovery.Auto, engine = {
                    http3 {
                        this.allowed = { allowed.load() }
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                    }
                    observability { eventListener = events }
                }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    repeat(2) { assertEquals(HttpProtocolVersion.HTTP_1_1, c.get(url).version) }
                    assertTrue((c.engine as KuicksilverEngine).altSvcSnapshot(Url(url)).isNotEmpty(), "Alt-Svc learned while disabled")
                    assertEquals(0, events.altSvcUsed.load())
                    allowed.store(true)
                    val r = c.get(url)
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                    assertEquals(AlternativeSource.AltSvc, r.kuicksilverDiagnostics?.alternativeSource)
                    assertEquals(1, events.altSvcUsed.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** An open HTTP/3 connection takes no new request while disabled; the request already on it finishes there. */
    @Test fun existingH3NotUsedWhileDisabled() =
        h3Test {
            val gate = CompletableDeferred<Unit>()
            val (server, port) =
                testServer {
                    routing {
                        get("/") { call.respondText("ok") }
                        get("/slow") {
                            call.respondBytesWriter {
                                writeStringUtf8("start")
                                flush()
                                gate.await()
                                writeStringUtf8("done")
                            }
                        }
                    }
                }
            val allowed = AtomicBoolean(true)
            try {
                testClient(Http3Discovery.Preferred, engine = {
                    http3 {
                        this.allowed = { allowed.load() }
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                    }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    coroutineScope {
                        val head = CompletableDeferred<HttpProtocolVersion>()
                        val slow =
                            async {
                                c.prepareGet("https://127.0.0.1:$port/slow").execute { r ->
                                    head.complete(r.version)
                                    r.bodyAsText()
                                }
                            }
                        assertEquals(HttpProtocolVersion.HTTP_3_0, head.await())
                        allowed.store(false)
                        val r = c.get("https://127.0.0.1:$port/")
                        assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                        assertEquals(ProtocolReason.Http3Disabled, r.kuicksilverDiagnostics?.reason)
                        assertTrue(engine.hasH3Connection(Url("https://127.0.0.1:$port/")), "the HTTP/3 connection stays open")
                        gate.complete(Unit)
                        assertEquals("startdone", slow.await())
                    }
                }
            } finally {
                gate.complete(Unit)
                server.stop(100, 500)
            }
        }

    /** H3Only promises never TCP: switched off, the call fails before any connection, TCP or UDP. */
    @Test fun negative_h3OnlyWhileDisabledFails() =
        clientTest {
            val served = AtomicInt(0)
            tlsH1WithSilentUdp(handler = { _, _, _ -> served.addAndFetch(1) }) { port ->
                testClient(Http3Discovery.H3Only, engine = { http3 { allowed = { false } } }).use { c ->
                    val e = assertFailsWith<UnsupportedOperationException> { c.get("https://127.0.0.1:$port/") }
                    assertTrue("http3 { allowed }" in (e.message ?: ""), "${e.message}")
                    val engine = c.engine as KuicksilverEngine
                    assertFalse(engine.h3.endpointBoundForTest, "no UDP socket was bound")
                    assertEquals(0, engine.h1.pool.liveCount, "no TCP connection was made")
                }
            }
            assertEquals(0, served.load())
        }

    /** A switch that throws leaves HTTP/3 on (fail-open) and is reported once per 5 minutes, not per call. */
    @Test fun negative_throwingSwitchFallsOpenAndWarnsOnce() =
        h3Test {
            val (server, port) = testServer(module = ok)
            val warnings = Warnings()
            try {
                testClient(Http3Discovery.Preferred, engine = {
                    http3 {
                        allowed = { throw IllegalStateException("remote config not loaded") }
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                    }
                    observability { logger = warnings }
                }).use { c ->
                    (c.engine as KuicksilverEngine).http3SwitchWarning.clock = { 0L } // no time passes: one warning at most
                    repeat(10) { assertEquals(HttpProtocolVersion.HTTP_3_0, c.get("https://127.0.0.1:$port/").version) }
                }
                assertEquals(1, warnings.lines.load().count { "http3 { allowed }" in it }, "${warnings.lines.load()}")
            } finally {
                server.stop(100, 500)
            }
        }

    /** A raw HTTP/3 server: `/slow` sends "start", then "done" once [gate] completes; the rest "ok". Keeps its connections. */
    private suspend fun CoroutineScope.recordingH3(
        gate: CompletableDeferred<Unit>,
        accepted: AtomicReference<List<Http3Connection>>,
        earlyData: Boolean = false,
    ): Http3Endpoint {
        val tls =
            tlsConfig(TlsRole.Server) {
                alpn = listOf(Http3Endpoint.H3)
                identity = ClientFixtures.identity()
            }
        val ep =
            Http3Endpoint.bind(
                InetSocketAddress("127.0.0.1", 0),
                QuicEndpointConfig
                    .Builder()
                    .apply { server = QuicServerConfig.Builder(tls).apply { acceptEarlyData = earlyData }.build() }
                    .build(),
            )
        launch {
            runCatching {
                while (true) {
                    val conn = ep.accept()
                    accepted.update { it + conn }
                    launch {
                        runCatching {
                            while (true) {
                                val r = conn.acceptRequest()
                                launch {
                                    runCatching {
                                        // "/echo" answers with the request body
                                        val echo = if (r.path == "/echo") r.body.readBuffer().readString() else null
                                        val w = r.respond(200, Http3Headers(emptyList()))
                                        if (echo != null) {
                                            w.output.writeStringUtf8(echo)
                                        } else if (r.path == "/slow") {
                                            w.output.writeStringUtf8("start")
                                            w.output.flush()
                                            gate.await()
                                            w.output.writeStringUtf8("done")
                                        } else {
                                            w.output.writeStringUtf8("ok")
                                        }
                                        w.finish()
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return ep
    }

    /**
     * `closeHttp3Connections()` sends GOAWAY on every HTTP/3 connection and takes them out of the pool: the next call opens a
     * new connection, the call in flight finishes on the old one, which closes after it.
     */
    @Test fun closeHttp3ConnectionsSendsGoAway() =
        h3Test {
            coroutineScope {
                val gate = CompletableDeferred<Unit>()
                val accepted = AtomicReference(emptyList<Http3Connection>())
                val ep = recordingH3(gate, accepted)
                val port = ep.localAddress.port
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val head = CompletableDeferred<Unit>()
                        val slow =
                            async {
                                c.prepareGet("https://127.0.0.1:$port/slow").execute { r ->
                                    head.complete(Unit)
                                    r.bodyAsText()
                                }
                            }
                        head.await()
                        c.closeHttp3Connections()
                        val first = accepted.load().single()
                        withTimeoutOrNull(30.seconds) { first.goAwayReceived.first { it != null } }
                            ?: fail("the server got no GOAWAY within 30 s")
                        assertEquals(0L, first.goAwayReceived.value, "a client's GOAWAY carries push ID 0 (no server push)")
                        assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText())
                        assertEquals(2, accepted.load().size, "the next call opened a new connection")
                        assertFalse(first.closed.isCompleted, "the connection with a call in flight stays open")
                        gate.complete(Unit)
                        assertEquals("startdone", slow.await())
                        withTimeoutOrNull(30.seconds) { first.closed.await() }
                            ?: fail("the old connection did not close within 30 s after its last call")
                    }
                } finally {
                    gate.complete(Unit)
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    /**
     * `closeHttp3Connections()` between a request getting its pooled connection and opening its stream: the request is
     * provably unsent (this client's own GOAWAY), so it goes again on a new connection instead of failing. With
     * [earlyData] the connection is a 0-RTT one, still handshaking when the request takes it: what the server sends is held
     * from before the connection until the close.
     */
    private fun closeWhileAcquired(earlyData: Boolean) =
        h3Test {
            coroutineScope {
                val gate = CompletableDeferred<Unit>().apply { complete(Unit) }
                val accepted = AtomicReference(emptyList<Http3Connection>())
                val ep = recordingH3(gate, accepted, earlyData)
                val port = ep.localAddress.port
                val fromServer = ReceiveGate()
                try {
                    testClient(Http3Discovery.H3Only, engine = {
                        http3 {
                            earlyData { enabled = earlyData }
                            endpointIoForTest = { local -> fromServer.open(local) }
                        }
                    }).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText())
                        // with 0-RTT: forget the connection, so the next request resumes on a new one in 0-RTT
                        if (earlyData) {
                            withTimeoutOrNull(30.seconds) { while (engine.h3.ticketsForTest() == 0) kotlinx.coroutines.yield() }
                                ?: fail("no session ticket within 30 s")
                            engine.h3.dropConnectionsForTest().forEach { it.close() }
                            fromServer.hold()
                        }
                        val fired = AtomicBoolean(false)
                        val handshaken = CompletableDeferred<Boolean>()
                        engine.h3.afterAcquireForTest = {
                            if (fired.compareAndSet(false, true)) {
                                handshaken.complete(
                                    engine.h3
                                        .connectionsForTest()
                                        .single()
                                        .quic.isHandshakeComplete,
                                )
                                c.closeHttp3Connections()
                                fromServer.release()
                            }
                        }
                        val r = c.get("https://127.0.0.1:$port/")
                        assertTrue(fired.load(), "the hook ran")
                        assertEquals(!earlyData, handshaken.await(), "the handshake was complete when the request had its connection")
                        assertEquals("ok", r.bodyAsText())
                        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts, "repeated once, on a new connection")
                        assertEquals(if (earlyData) 3 else 2, accepted.load().size)
                    }
                } finally {
                    fromServer.release()
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    @Test fun closeWhileAcquiredRepeatsOnANewConnection() = closeWhileAcquired(earlyData = false)

    @Test fun closeWhileAcquiredRepeatsOnANewConnectionIn0Rtt() = closeWhileAcquired(earlyData = true)

    /**
     * `closeHttp3Connections()` while a connection is being set up: the request waiting for it still gets it (no second
     * handshake), the reaper keeps the entry meanwhile, and the connection closes after that request.
     */
    @Test fun closeDuringSetupKeepsTheConnectionForItsRequest() =
        h3Test {
            coroutineScope {
                val gate = CompletableDeferred<Unit>().apply { complete(Unit) }
                val accepted = AtomicReference(emptyList<Http3Connection>())
                val ep = recordingH3(gate, accepted)
                val port = ep.localAddress.port
                val inSetup = CompletableDeferred<Unit>()
                val proceed = CompletableDeferred<Unit>()
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        engine.h3.beforeSetupForTest = {
                            inSetup.complete(Unit)
                            proceed.await()
                        }
                        val call = async { c.get("https://127.0.0.1:$port/").bodyAsText() }
                        inSetup.await()
                        c.closeHttp3Connections()
                        engine.h3.evictExpired()
                        assertEquals(1, engine.h3.connectionsForProbe(), "the connection being set up is still tracked")
                        proceed.complete(Unit)
                        assertEquals("ok", call.await())
                        assertEquals(1, accepted.load().size, "one handshake")
                        withTimeoutOrNull(30.seconds) {
                            accepted
                                .load()
                                .single()
                                .closed
                                .await()
                        }
                            ?: fail("the connection did not close within 30 s after its request")
                    }
                } finally {
                    proceed.complete(Unit)
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    /** WebTransport has no TCP fallback: switched off, `webTransport` fails before any connection. */
    @Test fun negative_webTransportWhileDisabledFails() =
        clientTest {
            testClient(Http3Discovery.Auto, engine = { http3 { allowed = { false } } }).use { c ->
                val e = assertFailsWith<UnsupportedOperationException> { c.webTransport("https://127.0.0.1:443/wt") }
                assertTrue("http3 { allowed }" in (e.message ?: ""), "${e.message}")
                val engine = c.engine as KuicksilverEngine
                assertFalse(engine.h3.endpointBoundForTest)
                assertEquals(0, engine.h3.webTransportSessions.value)
            }
        }

    /**
     * `closeHttp3Connections()` asks the server to wind every WebTransport session down: WT_DRAIN_SESSION. The server here
     * leaves the session open until the client ends it: one that closed it at the GOAWAY (which already asks for a drain,
     * section 4.7) could do so before the client's WT_DRAIN_SESSION, which then has no session left to mark.
     */
    @Test fun closeHttp3ConnectionsDrainsWebTransportSessions() =
        h3Test {
            val drained = CompletableDeferred<Unit>()
            val serverEnd = CompletableDeferred<WebTransportCloseInfo>()
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing {
                        webTransport("/wt") { session ->
                            session.drainRequested.first { it }
                            drained.complete(Unit)
                            serverEnd.complete(session.closed.await())
                        }
                    }
                }
            try {
                testClient(Http3Discovery.Auto).use { c ->
                    val session = c.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals(1, (c.engine as KuicksilverEngine).h3.sessionCountForTest)
                    c.closeHttp3Connections()
                    assertTrue(session.drainRequested.value, "the client's own session winds down too (section 4.7)")
                    withTimeoutOrNull(30.seconds) { drained.await() } ?: fail("the server saw no drain within 30 s")
                    session.close(0, "drained")
                    val info = withTimeoutOrNull(30.seconds) { serverEnd.await() } ?: fail("the session did not end")
                    assertEquals("drained", info.reason)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** A WebSocket while switched off goes over HTTP/1.1 for that reason. */
    @Test fun webSocketWhileDisabledIsHttp3Disabled() =
        clientTest {
            val (server, port) =
                testServer {
                    install(io.ktor.server.websocket.WebSockets)
                    routing { webSocket("/ws") { close() } }
                }
            try {
                testClient(Http3Discovery.Preferred, engine = { http3 { allowed = { false } } }) {
                    install(io.ktor.client.plugins.websocket.WebSockets)
                }.use { c ->
                    var d: ProtocolDiagnostics? = null
                    c.webSocket("wss://127.0.0.1:$port/ws") { d = call.response.kuicksilverDiagnostics }
                    assertEquals(HttpProtocolVersion.HTTP_1_1, d?.protocol)
                    assertEquals(ProtocolReason.Http3Disabled, d?.reason)
                    assertEquals(FallbackReason.Http3Disabled, d?.fallback)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A streamed (non-replayable) body: a request refused by this client's own GOAWAY before anything went out is repeated
     * on a new connection with its body intact, instead of failing with RequestBodyConsumedException.
     */
    @Test fun streamedBodyRefusedByOwnGoAwayIsRepeated() =
        h3Test {
            coroutineScope {
                val gate = CompletableDeferred<Unit>().apply { complete(Unit) }
                val accepted = AtomicReference(emptyList<Http3Connection>())
                val ep = recordingH3(gate, accepted)
                val port = ep.localAddress.port
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText())
                        val fired = AtomicBoolean(false)
                        engine.h3.afterAcquireForTest = { if (fired.compareAndSet(false, true)) c.closeHttp3Connections() }
                        val r =
                            c.post("https://127.0.0.1:$port/echo") {
                                setBody(
                                    io.ktor.utils.io
                                        .ByteReadChannel("streamed body"),
                                ) // a ReadChannelContent: not replayable
                            }
                        assertTrue(fired.load())
                        assertEquals("streamed body", r.bodyAsText())
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts)
                        assertEquals(2, accepted.load().size)
                    }
                } finally {
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    /**
     * The same after the server's GOAWAY, known to the client once the request holds the connection: the request is refused
     * before anything of it went out (RequestNotProcessed.neverSent), its streamed body stays unread, and the engine sends
     * it again on a new connection with that same body (an HTTP/3 request that ended its body on every failure lost it).
     */
    @Test fun streamedBodyRefusedByServerGoAwayIsRepeated() =
        h3Test {
            coroutineScope {
                val gate = CompletableDeferred<Unit>().apply { complete(Unit) }
                val accepted = AtomicReference(emptyList<Http3Connection>())
                val ep = recordingH3(gate, accepted)
                val port = ep.localAddress.port
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText())
                        val held = AtomicReference<Http3Connection?>(null)
                        val fired = AtomicBoolean(false)
                        engine.h3.beforeCountForTest = { conn -> held.compareAndSet(null, conn) }
                        engine.h3.afterAcquireForTest = {
                            if (fired.compareAndSet(false, true)) {
                                launch { runCatching { accepted.load().single().goAway() } }
                                withTimeoutOrNull(5.seconds) { held.load()!!.goAwayReceived.first { it != null } }
                                    ?: fail("the client never received the server's GOAWAY")
                            }
                        }
                        val r =
                            c.post("https://127.0.0.1:$port/echo") {
                                setBody(
                                    io.ktor.utils.io
                                        .ByteReadChannel("streamed body"),
                                ) // a ReadChannelContent: not replayable
                            }
                        assertTrue(fired.load(), "the GOAWAY came while the request held the connection")
                        assertEquals("streamed body", r.bodyAsText(), "the repeated request carried the same body")
                        assertEquals(2, r.kuicksilverDiagnostics?.attempts, "the request went twice")
                        assertEquals(2, accepted.load().size, "the second attempt used a new connection")
                    }
                } finally {
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    /**
     * A body from a writer (replayable: each attempt runs its own writer into its own channel) refused by this client's own
     * GOAWAY before anything went out: the request goes again with a new writer, and the first attempt's writer ends
     * instead of waiting forever on a channel no one reads. It ran in the call's context, so it held the call's Job open,
     * and with it the release of the connection the second attempt used (H3Pool.execute releases at the Job's completion).
     */
    @Test fun writerBodyOfARefusedAttemptEndsAndTheConnectionIsReleased() =
        h3Test {
            coroutineScope {
                val gate = CompletableDeferred<Unit>().apply { complete(Unit) }
                val accepted = AtomicReference(emptyList<Http3Connection>())
                val ep = recordingH3(gate, accepted)
                val port = ep.localAddress.port
                try {
                    testClient(Http3Discovery.H3Only).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText())
                        val fired = AtomicBoolean(false)
                        engine.h3.afterAcquireForTest = { if (fired.compareAndSet(false, true)) c.closeHttp3Connections() }
                        val size = 4 * 1024 * 1024 // far more than a channel buffers: the refused attempt's writer suspends
                        val started = AtomicInt(0)
                        val firstEnded = CompletableDeferred<Unit>()
                        val body =
                            object : io.ktor.http.content.OutgoingContent.WriteChannelContent() {
                                override val contentLength: Long = size.toLong()

                                override suspend fun writeTo(channel: io.ktor.utils.io.ByteWriteChannel) {
                                    val attempt = started.addAndFetch(1)
                                    try {
                                        val chunk = ByteArray(64 * 1024) { 'a'.code.toByte() }
                                        repeat(size / chunk.size) { channel.writeFully(chunk) }
                                    } finally {
                                        if (attempt == 1) firstEnded.complete(Unit)
                                    }
                                }
                            }
                        val text =
                            withTimeoutOrNull(20.seconds) { c.post("https://127.0.0.1:$port/echo") { setBody(body) }.bodyAsText() }
                                ?: fail("the call never ended (writers started: ${started.load()})")
                        assertEquals(size, text.length, "the repeated request carried the whole body")
                        assertTrue(fired.load(), "the first attempt was refused by the client's GOAWAY")
                        assertEquals(2, started.load(), "each attempt ran its own writer")
                        withTimeoutOrNull(5.seconds) { firstEnded.await() } ?: fail("the refused attempt's writer never ended")
                        withTimeoutOrNull(5.seconds) {
                            engine.h3.releasesForTest.first { engine.h3.activeForTest().all { (_, active) -> active == 0 } }
                        } ?: fail("a connection is still counted in use after the call: ${engine.h3.activeForTest()}")
                    }
                } finally {
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    /** A race whose HTTP/3 setup was retired by closeHttp3Connections() still serves its request on it: one handshake. */
    @Test fun raceSetupRetiredMidwayIsStillUsed() =
        h3Test {
            coroutineScope {
                val gate = CompletableDeferred<Unit>().apply { complete(Unit) }
                val accepted = AtomicReference(emptyList<Http3Connection>())
                val ep = recordingH3(gate, accepted)
                val port = ep.localAddress.port
                val inSetup = CompletableDeferred<Unit>()
                val proceed = CompletableDeferred<Unit>()
                try {
                    // INFINITE: HTTP/1.1 only after HTTP/3 failed, and nothing listens on TCP
                    testClient(Http3Discovery.Preferred, engine = { http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } }).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        engine.h3.beforeSetupForTest = {
                            inSetup.complete(Unit)
                            proceed.await()
                        }
                        val call = async { c.get("https://127.0.0.1:$port/") }
                        inSetup.await()
                        c.closeHttp3Connections()
                        proceed.complete(Unit)
                        val r = call.await()
                        assertEquals("ok", r.bodyAsText())
                        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                        assertEquals(1, accepted.load().size, "one handshake")
                    }
                } finally {
                    proceed.complete(Unit)
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    /**
     * closeHttp3Connections() between picking a WebTransport session's connection and its CONNECT: the connection got a
     * GOAWAY, so the CONNECT is not sent and `webTransport` fails (the app falls back), the connection closed.
     */
    @Test fun webTransportConnectingWhenClosedFails() =
        h3Test {
            val (server, port) =
                testServer(configure = {
                    http3 { webTransport { enabled = true } }
                }) { routing { webTransport("/wt") { it.closed.await() } } }
            try {
                testClient(Http3Discovery.Auto).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    engine.h3.webTransportStepForTest = { step -> if (step == "connection") c.closeHttp3Connections() }
                    val e = assertFailsWith<IllegalStateException> { c.webTransport("https://127.0.0.1:$port/wt") }
                    assertTrue("closeHttp3Connections" in (e.message ?: ""), "${e.message}")
                    assertTrue(e.cause is io.kuicksilver.http3.Http3Exception.RequestNotProcessed, "${e.cause}")
                    withTimeoutOrNull(30.seconds) { engine.h3.webTransportSessions.first { it == 0 } }
                        ?: fail("the session's place was not freed")
                    withTimeoutOrNull(30.seconds) { while (engine.h3.connectionsForProbe() != 0) kotlinx.coroutines.yield() }
                        ?: fail("the drained connection did not close")
                    assertEquals(0, engine.h3.sessionCountForTest)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** closeHttp3Connections() between the CONNECT and the session's tracking: the session is drained when it is tracked. */
    @Test fun webTransportSessionTrackedAfterCloseIsDrained() =
        h3Test {
            val drained = CompletableDeferred<Unit>()
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing {
                        webTransport("/wt") { session ->
                            session.drainRequested.first { it }
                            drained.complete(Unit)
                            session.closed.await()
                        }
                    }
                }
            try {
                testClient(Http3Discovery.Auto).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    engine.h3.webTransportStepForTest = { step -> if (step == "connected") c.closeHttp3Connections() }
                    val session = c.webTransport("https://127.0.0.1:$port/wt")
                    assertTrue(session.drainRequested.value, "drained when tracked")
                    withTimeoutOrNull(30.seconds) { drained.await() } ?: fail("the server saw no drain within 30 s")
                    session.close(0, "")
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }
}
