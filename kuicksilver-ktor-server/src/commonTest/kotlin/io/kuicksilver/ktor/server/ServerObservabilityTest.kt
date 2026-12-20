// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.ApplicationCall
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.abandonmentMeetsFinalFlushForTest
import io.kuicksilver.http3.afterResponseFinForTest
import io.kuicksilver.http3.http3Request
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionInfo
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** The server engine's event listener, logger and qlog wiring, and `stop(grace)` on the QUIC side. */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)
class ServerObservabilityTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private companion object {
        /** How long a client that comes after the stop waits for its handshake: a refusal ends it long before. */
        val LATE_HANDSHAKE = 30.seconds

        /** The bound on the refusal of a late client: a third of [LATE_HANDSHAKE], ample for a loaded host. */
        val REFUSED_WITHIN = 10.seconds
    }

    /** Lines appended from any thread. */
    private class Lines {
        private val ref = AtomicReference<List<String>>(emptyList())
        val all: List<String> get() = ref.load()

        operator fun plusAssign(line: String) {
            while (true) {
                val old = ref.load()
                if (ref.compareAndSet(old, old + line)) return
            }
        }
    }

    private fun get(path: String = "/") = http3Request("GET", "server.test", path)

    private suspend fun eventually(cond: () -> Boolean) = withTimeout(5.seconds) { while (!cond()) delay(10) }

    /**
     * A new HTTP/3 client is refused at its first Initial once the stop began, while the call in flight (held until the
     * refusal was seen) still finishes. The late clients wait up to [LATE_HANDSHAKE] for their handshake, so a refusal
     * within [REFUSED_WITHIN] (a third of it) is the server's CONNECTION_REFUSED, never a client that gave up.
     */
    @Test fun stopRefusesNewHttp3ClientsWhileInFlightCallsFinish() =
        h3ServerTest {
            val arrived = CompletableDeferred<Unit>()
            val refusedSeen = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer {
                    routing {
                        get("/slow") {
                            arrived.complete(Unit)
                            refusedSeen.await()
                            call.respondText("done")
                        }
                    }
                }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                coroutineScope {
                    val response = async { c.request(get("/slow")).let { it.status to it.body.readFullBody().decodeToString() } }
                    arrived.await()
                    val t0 = TimeSource.Monotonic.markNow()
                    // the grace period outlasts the wait for the refusal: the call in flight is never cut short by it
                    val stop = async(Dispatchers.Default) { server.stop(40_000, 50_000) }
                    // a new client is refused at its first Initial (CONNECTION_REFUSED) while the call in flight still runs
                    var refused: QuicException.ConnectionLost.TransportClosed? = null
                    val lateQuic = quicConfig { handshakeTimeout = LATE_HANDSHAKE }
                    withTimeout(REFUSED_WITHIN) {
                        while (refused == null) {
                            val late = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                            try {
                                late
                                    .connect(
                                        InetSocketAddress("127.0.0.1", port),
                                        ServerFixtures.clientTls(alpn = listOf("h3")),
                                        lateQuic,
                                    ).close()
                                delay(20) // the stop has not reached the endpoint yet
                            } catch (e: QuicException.ConnectionLost.TransportClosed) {
                                refused = e
                            } finally {
                                late.close()
                            }
                        }
                    }
                    assertEquals(TransportError.CONNECTION_REFUSED, refused!!.code)
                    assertTrue(t0.elapsedNow() < REFUSED_WITHIN, "refused at the Initial, not after a handshake timeout")
                    refusedSeen.complete(Unit)
                    assertEquals(200 to "done", response.await(), "the in-flight call finished in the grace period")
                    stop.await()
                }
                c.close()
            } finally {
                ep.close()
                runCatching { server.stop(100, 500) }
            }
        }

    /** At the grace deadline what is left closes with H3_NO_ERROR (RFC 9114 section 5.2), not QUIC application code 0. */
    @Test fun stopAtTheGraceDeadlineClosesWithH3NoError() =
        h3ServerTest {
            val arrived = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer {
                    routing {
                        get("/forever") {
                            arrived.complete(Unit)
                            delay(60_000)
                            call.respondText("late")
                        }
                    }
                }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                coroutineScope {
                    val call = async { runCatching { c.request(get("/forever")).body.readFullBody() } }
                    arrived.await()
                    val t0 = TimeSource.Monotonic.markNow()
                    server.stop(300, 3000)
                    assertTrue(t0.elapsedNow() < 3000.milliseconds, "stop returned within timeoutMillis: ${t0.elapsedNow()}")
                    val closed = withTimeout(5.seconds) { c.quic.closed.await() }
                    val app = closed as QuicException.ConnectionLost.ApplicationClosed
                    assertEquals(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR, app.code, "$closed")
                    assertTrue(call.await().isFailure, "the call still running at the deadline did not complete")
                }
            } finally {
                ep.close()
                runCatching { server.stop(100, 500) }
            }
        }

    /**
     * A connection whose handshake completes after the stop began (RFC 9114 section 5.2) is still served: it gets GOAWAY at
     * once, and the stop ends when it is idle instead of waiting out the whole grace period.
     */
    @Test fun aConnectionAcceptedDuringStopGetsGoAwayAndTheStopEndsEarly() =
        h3ServerTest {
            val (server, port) = tlsServer { routing { get("/") { call.respondText("ok") } } }
            val gate = CompletableDeferred<Unit>()
            val held = CompletableDeferred<Unit>()
            server.engine.afterH3AcceptForTest = {
                held.complete(Unit)
                gate.await()
            }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                withTimeout(5.seconds) { held.await() } // accepted by QUIC, not yet served by the engine
                coroutineScope {
                    val t0 = TimeSource.Monotonic.markNow()
                    val stop = async(Dispatchers.Default) { server.stop(20_000, 30_000) }
                    eventually { server.engine.h3ListenersForProbe.all { it.stopping } }
                    gate.complete(Unit)
                    withTimeout(5.seconds) { c.goAwayReceived.first { it != null } }
                    withTimeout(10.seconds) { stop.await() }
                    assertTrue(t0.elapsedNow() < 10.seconds, "the stop ended once the connection was idle: ${t0.elapsedNow()}")
                    val app = c.quic.closed.await() as QuicException.ConnectionLost.ApplicationClosed
                    assertEquals(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR, app.code, "$app")
                }
            } finally {
                gate.complete(Unit)
                ep.close()
                runCatching { server.stop(100, 500) }
            }
        }

    private class Recorder : KuicksilverServerEventListener() {
        val lines = Lines()

        /** Completed at the first `connectionClosed`. */
        val closed = CompletableDeferred<Unit>()

        override fun connectionOpened(
            protocol: HttpProtocolVersion,
            remote: InetSocketAddress?,
        ) {
            lines += "opened $protocol ${remote != null}"
        }

        override fun connectionClosed(
            protocol: HttpProtocolVersion,
            remote: InetSocketAddress?,
        ) {
            lines += "closed $protocol"
            closed.complete(Unit)
        }

        override fun requestStarted(
            protocol: HttpProtocolVersion,
            call: ApplicationCall,
        ) {
            lines += "started $protocol ${call.request.local.uri}"
        }

        override fun requestEnded(
            protocol: HttpProtocolVersion,
            call: ApplicationCall,
            cause: Throwable?,
        ) {
            lines += "ended $protocol ${call.response.status()?.value} ${cause == null}"
        }
    }

    @Test fun theEventListenerHearsHttp1AndHttp3() =
        h3ServerTest {
            val events = Recorder()
            val (server, port) = tlsServer({ observability { eventListener = events } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val raw = rawHttp(port, "GET /?h1 HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(raw.startsWith("HTTP/1.1 200"), raw)
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    val r = c.request(get("/?h3"))
                    assertEquals("ok", r.body.readFullBody().decodeToString())
                    c.close()
                } finally {
                    ep.close()
                }
                eventually { events.lines.all.size >= 8 }
                val e = events.lines.all
                assertEquals(
                    listOf("opened HTTP/1.1 true", "started HTTP/1.1 /?h1", "ended HTTP/1.1 200 true", "closed HTTP/1.1"),
                    e.filter { "HTTP/1.1" in it },
                )
                assertEquals(
                    listOf("opened HTTP/3.0 true", "started HTTP/3.0 /?h3", "ended HTTP/3.0 200 true", "closed HTTP/3.0"),
                    e.filter { "HTTP/3.0" in it },
                )
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A handler that fails after its response went out whole, over HTTP/1.1 and HTTP/3: nothing can answer the failure
     * any more (Ktor's error handling only logs it), and the call ends with it as the cause of `requestEnded` (before,
     * such a call was reported as a success). HTTP/2: `ServerH2StreamTest.negative_aFailureAfterACompleteAnswerIsTheCallsCause`.
     */
    @Test fun negative_aFailureAfterACompleteAnswerIsTheCallsCause() =
        h3ServerTest {
            val causes = kotlinx.coroutines.flow.MutableStateFlow(emptyList<Pair<HttpProtocolVersion, Throwable?>>())
            val listener =
                object : KuicksilverServerEventListener() {
                    override fun requestEnded(
                        protocol: HttpProtocolVersion,
                        call: ApplicationCall,
                        cause: Throwable?,
                    ) {
                        causes.value = causes.value + (protocol to cause)
                    }
                }
            val (server, port) =
                tlsServer({ observability { eventListener = listener } }) {
                    routing {
                        get("/") {
                            call.respondText("ok")
                            throw IllegalStateException("failed after the answer")
                        }
                    }
                }
            try {
                val raw = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(raw.startsWith("HTTP/1.1 200") && raw.endsWith("ok"), raw)
                withTimeout(10.seconds) { causes.first { it.size == 1 } }
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    val r = c.request(get("/"))
                    assertEquals("ok", r.body.readFullBody().decodeToString())
                    c.close()
                } finally {
                    ep.close()
                }
                withTimeout(10.seconds) { causes.first { it.size == 2 } }
                val unreported =
                    causes.value.filterNot { (_, cause) ->
                        generateSequence(cause) { it.cause }.any { it is IllegalStateException && it.message == "failed after the answer" }
                    }
                assertEquals(emptyList(), unreported, "requestEnded reports the failure after the answer")
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An HTTP/3 connection is reported closed only once the engine is done with it: after the requests it accepted left the
     * pipeline, even when the client closed the connection as soon as it had the answer (before, `connectionClosed` came as
     * the connection stopped accepting requests, before the `requestEnded` of a handler still running after its response).
     */
    @Test fun anHttp3ConnectionIsReportedClosedAfterItsRequestsEnded() =
        h3ServerTest {
            val events = Recorder()
            val noMoreRequests = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer({ observability { eventListener = events } }) {
                    routing {
                        get("/") {
                            call.respondText("ok")
                            // still in the pipeline after the answer went out, until the connection takes no more requests
                            noMoreRequests.await()
                        }
                    }
                }
            server.engine.afterH3RequestsAcceptedForTest = { noMoreRequests.complete(Unit) }
            try {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    assertEquals(
                        "ok",
                        c
                            .request(get("/?h3"))
                            .body
                            .readFullBody()
                            .decodeToString(),
                    )
                    c.close()
                } finally {
                    ep.close()
                }
                eventually { events.lines.all.size >= 4 }
                assertEquals(
                    listOf("opened HTTP/3.0 true", "started HTTP/3.0 /?h3", "ended HTTP/3.0 200 true", "closed HTTP/3.0"),
                    events.lines.all,
                )
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A response whose FIN the transport has is complete (RFC 9114 section 4.1), also when the client, which then has all of
     * it, closes the connection before the server's writer marked it complete: the handler is not cancelled for that close,
     * and its call ends without a cause. Before, the connection's end in that gap cancelled a handler that had answered in
     * full as abandoned, and `requestEnded` reported the 200 with a cause. The hook holds the gap until the connection is
     * gone and the engine's abandonment watch has met the flush: before the fix, the watch cancelled the handler there,
     * the hook's wait with it.
     */
    @Test fun aResponseWhoseFinWasHandedOverIsCompleteThoughTheClientClosedAtOnce() =
        h3ServerTest {
            val events = Recorder()
            val handler = CompletableDeferred<String>()
            val (server, port) =
                tlsServer({ observability { eventListener = events } }) {
                    routing {
                        get("/") {
                            try {
                                call.respondText("ok")
                                handler.complete("answered")
                            } catch (e: kotlinx.coroutines.CancellationException) {
                                handler.complete("cancelled: ${e.message}")
                                throw e
                            }
                        }
                    }
                }
            val closedInTheGap = CompletableDeferred<Boolean>()
            val watchMetTheFlush = CompletableDeferred<Unit>()
            server.engine.h3ConnectionForTest = { conn ->
                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                conn.abandonmentMeetsFinalFlushForTest { watchMetTheFlush.complete(Unit) }
                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                conn.afterResponseFinForTest {
                    // the FIN is the transport's: the client reads the whole body and closes the connection meanwhile
                    closedInTheGap.complete(kotlinx.coroutines.withTimeoutOrNull(10.seconds) { conn.quic.closed.await() } != null)
                    kotlinx.coroutines.withTimeoutOrNull(10.seconds) { watchMetTheFlush.await() }
                }
            }
            try {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    assertEquals(
                        "ok",
                        c
                            .request(get("/?h3"))
                            .body
                            .readFullBody()
                            .decodeToString(),
                    )
                    c.close()
                } finally {
                    ep.close()
                }
                assertTrue(withTimeout(15.seconds) { closedInTheGap.await() }, "the connection did not close while the writer waited")
                assertEquals("answered", withTimeout(15.seconds) { handler.await() })
                assertTrue(watchMetTheFlush.isCompleted, "the abandonment watch did not meet the final flush")
                withTimeout(15.seconds) { events.closed.await() } // the last of the four: after the call's end
                assertEquals(
                    listOf("opened HTTP/3.0 true", "started HTTP/3.0 /?h3", "ended HTTP/3.0 200 true", "closed HTTP/3.0"),
                    events.lines.all,
                )
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun anEventListenerThrowingCancellationNeverStopsServing() =
        h3ServerTest {
            // not suspending callbacks: a CancellationException out of one is the listener's bug; HTTP/3 accepting goes on
            val throwing =
                object : KuicksilverServerEventListener() {
                    private fun bug(): Nothing = throw kotlinx.coroutines.CancellationException("listener bug")

                    override fun connectionOpened(
                        protocol: HttpProtocolVersion,
                        remote: InetSocketAddress?,
                    ): Unit = bug()

                    override fun connectionClosed(
                        protocol: HttpProtocolVersion,
                        remote: InetSocketAddress?,
                    ): Unit = bug()

                    override fun requestStarted(
                        protocol: HttpProtocolVersion,
                        call: ApplicationCall,
                    ): Unit = bug()

                    override fun requestEnded(
                        protocol: HttpProtocolVersion,
                        call: ApplicationCall,
                        cause: Throwable?,
                    ): Unit = bug()
                }
            val log = CapturedLog()
            val (server, port) =
                tlsServer({
                    observability { eventListener = throwing }
                }, log = log) { routing { get("/") { call.respondText("ok") } } }
            try {
                repeat(2) {
                    val raw = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                    assertTrue(raw.startsWith("HTTP/1.1 200"), raw)
                }
                repeat(2) {
                    val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                    try {
                        withTimeout(10.seconds) {
                            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                            assertEquals(
                                "ok",
                                c
                                    .request(get())
                                    .body
                                    .readFullBody()
                                    .decodeToString(),
                            )
                            c.close()
                        }
                    } finally {
                        ep.close()
                    }
                }
            } finally {
                server.stop(100, 500)
            }
            // each failure is logged as a warning with the listener's exception, not printed
            for (what in listOf("connectionOpened", "connectionClosed", "requestStarted", "requestEnded")) {
                log.assertLogged("WARN", "Kuicksilver server event listener failed in $what", "listener bug")
            }
        }

    @Test fun loggerQlogAndConnectionListenerReachTheHttp3Endpoint() =
        h3ServerTest {
            val lines = Lines()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        lines += message
                    }
                }
            val traces = Lines()
            val qlog =
                object : QlogSink {
                    override fun open(
                        odcidHex: String,
                        role: TlsRole,
                    ): QlogTrace? {
                        traces += "$odcidHex $role"
                        return null
                    }
                }
            val opened = Lines()
            val listener =
                object : ConnectionListener {
                    override fun onOpened(connection: ConnectionInfo) {
                        opened += connection.id
                    }
                }
            val (server, port) =
                tlsServer({
                    observability {
                        this.logger = logger
                        this.qlog = qlog
                        connectionListener = listener
                    }
                }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    assertEquals(
                        "ok",
                        c
                            .request(get())
                            .body
                            .readFullBody()
                            .decodeToString(),
                    )
                    c.close()
                } finally {
                    ep.close()
                }
                eventually { lines.all.any { "handshake complete" in it } }
                assertEquals(1, opened.all.size)
                assertEquals(listOf("${opened.all[0]} Server"), traces.all)
            } finally {
                server.stop(100, 500)
            }
        }
}
