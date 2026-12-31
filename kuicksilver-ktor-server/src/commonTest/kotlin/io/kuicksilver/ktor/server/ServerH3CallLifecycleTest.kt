// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.httpMethod
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedWriteChannelException
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The life of an HTTP/3 call and of its connection in the engine, as HTTP/1.1 and HTTP/2 have it: a cancelled call ends
 * quietly, a request body that stops arriving is answered 408, and a connection without requests gets GOAWAY after
 * `http3 { idleTimeout }`.
 */
class ServerH3CallLifecycleTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val extended =
        http3Settings {
            enableConnectProtocol = true
            webTransport { enabled = true }
        }

    private suspend fun <T> h3(
        port: Int,
        keepAlive: Boolean = false,
        block: suspend (Http3Connection) -> T,
    ): T {
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val c =
                ep.connect(
                    InetSocketAddress("127.0.0.1", port),
                    ServerFixtures.clientTls(alpn = listOf("h3")),
                    // a client that keeps its connection alive with PINGs and nothing else
                    quic = if (keepAlive) quicConfig { this.keepAlive = 200.milliseconds } else io.kuicksilver.quic.QuicConfig.Default,
                    settings = extended,
                )
            try {
                return block(c)
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    private class Ended {
        val causes = MutableStateFlow(emptyList<Throwable?>())

        /** The status of each POST as it ended: another process that dials this port may send a GET of its own. */
        val postStatuses = Channel<Int?>(Channel.UNLIMITED)
        val listener =
            object : KuicksilverServerEventListener() {
                override fun requestEnded(
                    protocol: HttpProtocolVersion,
                    call: ApplicationCall,
                    cause: Throwable?,
                ) {
                    causes.update { it + cause }
                    if (call.request.httpMethod == HttpMethod.Post) postStatuses.trySend(call.response.status()?.value)
                }
            }
    }

    private val getHold = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "server.test", ":path" to "/hold")

    private enum class HeldEnd { CANCEL, DROP, STOP }

    /**
     * A client that abandons its request (STOP_SENDING and a reset with H3_REQUEST_CANCELLED, RFC 9114 section 4.1.1: a
     * browser leaving a page) ends the call as a cancellation, never as an "Unhandled server error": the application log
     * gets no warning or error for it, and the call still ends with the cancellation as its cause. HTTP/1.1 and HTTP/2
     * calls end so through the engine's call phase; HTTP/3 calls ran Ktor's own, where a cancelled call ended without a
     * cause (`requestEnded` reported a success) and an error response was tried on its dead stream.
     */
    @Test fun negative_clientCancelIsNotAnUnhandledServerError() = heldCallsEndQuietly(HeldEnd.CANCEL)

    /** As above, for every request of a connection the client closes. */
    @Test fun negative_droppedConnectionIsNotAnUnhandledServerError() = heldCallsEndQuietly(HeldEnd.DROP)

    /** As above, for the calls a stopping server cancels once its grace period is over. */
    @Test fun negative_stopCancellingHeldCallsIsNotAnUnhandledServerError() = heldCallsEndQuietly(HeldEnd.STOP)

    private fun heldCallsEndQuietly(how: HeldEnd) =
        h3ServerTest {
            val log = CapturedLog()
            val started = MutableStateFlow(0)
            val ended = Ended()
            val (server, port) =
                tlsServer(configure = { observability { eventListener = ended.listener } }, log = log) {
                    routing {
                        get("/hold") {
                            started.update { it + 1 }
                            awaitCancellation()
                        }
                        get("/") { call.respondText("ok") }
                    }
                }
            val held = 5
            try {
                h3(port) { c ->
                    val streams =
                        List(held) {
                            c.quic.openBidi().also { st ->
                                st.output.writeFully(rawHeadersFrame(rawFieldSection(getHold)))
                                st.output.flush()
                            }
                        }
                    withTimeout(10.seconds) { started.first { it == held } }
                    when (how) {
                        HeldEnd.CANCEL -> {
                            for (st in streams) {
                                st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                                st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                            }
                            withTimeout(10.seconds) { ended.causes.first { it.size == held } }
                            // the connection goes on: the cancellations were the requests' alone
                            val r = withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }
                            assertEquals(200, r.status)
                            assertEquals("ok", r.body.readFullBody().decodeToString())
                        }

                        HeldEnd.STOP -> {
                            server.stop(100, 500)
                        }

                        HeldEnd.DROP -> {}
                    }
                }
                withTimeout(10.seconds) { ended.causes.first { it.size >= held } }
                assertEquals(emptyList(), log.callLines, "a cancelled call is not a server error")
                val causes = ended.causes.value.take(held)
                assertTrue(causes.all { it != null }, "each held call still ends with its cancellation as the cause: $causes")
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A request body that stops arriving fails the handler's read after `http3 { idleTimeout }`, and the call is answered
     * 408 (RFC 9110 section 15.5.9), as on HTTP/1.1 and HTTP/2; the connection goes on. Before, the handler waited for
     * as long as the client kept the connection.
     */
    @Test fun negative_requestBodyStallIs408() =
        h3ServerTest {
            val ended = Ended()
            val (server, port) =
                tlsServer(configure = {
                    http3 { idleTimeout = 1.seconds }
                    observability { eventListener = ended.listener }
                }) {
                    routing {
                        post("/") { call.respondText(call.receiveText()) }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                h3(port, keepAlive = true) { c ->
                    val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                    val st = c.quic.openBidi()
                    st.output.writeFully(rawHeadersFrame(rawFieldSection(post + ("content-length" to "10"))))
                    st.output.writeFully(byteArrayOf(0x00, 0x03) + "abc".encodeToByteArray()) // a DATA frame of 3 of the 10 bytes
                    st.output.flush()
                    assertEquals(408, withTimeout(15.seconds) { ended.postStatuses.receive() })
                    // the response ends the stream: HEADERS, the fixed text, FIN
                    val frames = withTimeout(10.seconds) { rawFrames(st.input.readFullBody()) }
                    assertEquals(1L, frames.first().first, "a HEADERS frame first: ${frames.map { it.first }}")
                    assertTrue(
                        frames.any { it.first == 0L && it.second.decodeToString() == "Request Timeout" },
                        "${frames.map { it.first }}",
                    )
                    // and the connection serves the next request
                    val r = withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }
                    assertEquals(200, r.status)
                    r.body.readFullBody()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A slow upload that keeps moving is read in full: each wait for content has its own deadline. */
    @Test fun slowButMovingBodyIsReadInFull() =
        h3ServerTest {
            val got = CompletableDeferred<String>()
            val (server, port) =
                tlsServer(configure = { http3 { idleTimeout = 2.seconds } }) {
                    routing {
                        post("/") {
                            val text = call.receiveText()
                            got.complete(text)
                            call.respondText("ok")
                        }
                    }
                }
            try {
                h3(port, keepAlive = true) { c ->
                    val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                    val st = c.quic.openBidi()
                    st.output.writeFully(rawHeadersFrame(rawFieldSection(post + ("content-length" to "5"))))
                    st.output.flush()
                    // five pieces, each a second after the one before: 4 s in all, twice the idle time, never 2 s without a byte
                    for (ch in "hello") {
                        assertNull(withTimeoutOrNull(1.seconds) { got.await() }, "the body was not complete yet")
                        st.output.writeFully(byteArrayOf(0x00, 0x01, ch.code.toByte()))
                        st.output.flush()
                    }
                    st.output.flushAndClose()
                    assertEquals("hello", withTimeout(10.seconds) { got.await() })
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A client that only keeps its connection alive (PINGs, no request) holds a connection slot of the listener for good:
     * the QUIC idle timeout never fires, since every PING is activity. After `http3 { idleTimeout }` without a request
     * the server sends GOAWAY (RFC 9114 section 5.2) and the connection closes, as an idle HTTP/2 connection's does.
     */
    @Test fun negative_clientThatOnlyPingsGetsGoAwayWhenIdle() =
        h3ServerTest {
            val (server, port) =
                tlsServer(configure = { http3 { idleTimeout = 1.seconds } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                h3(port, keepAlive = true) { c ->
                    // one request first: the idle time counts from the end of the last one, too
                    assertEquals(200, withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }.status)
                    assertNotNull(withTimeout(10.seconds) { c.goAwayReceived.first { it != null } }, "no GOAWAY for an idle connection")
                    withTimeout(10.seconds) { c.closed.await() }
                }
                // and one that never sent a request at all
                h3(port, keepAlive = true) { c ->
                    assertNotNull(
                        withTimeout(10.seconds) { c.goAwayReceived.first { it != null } },
                        "no GOAWAY for a connection without requests",
                    )
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An open request is not idleness, whatever its age: a held GET and a WebTransport session without traffic keep their
     * connections past the idle time, and the connection of the GET still serves a request then.
     */
    @Test fun anOpenRequestOrSessionKeepsItsConnectionPastTheIdleTime() =
        h3ServerTest {
            val release = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer(configure = {
                    http3 {
                        idleTimeout = 1.seconds
                        webTransport { enabled = true }
                    }
                }) {
                    routing {
                        get("/hold") {
                            release.await()
                            call.respondText("held")
                        }
                        get("/") { call.respondText("ok") }
                        webTransport("/wt") { it.closed.await() }
                    }
                }
            try {
                h3(port, keepAlive = true) { c ->
                    val st = c.quic.openBidi()
                    st.output.writeFully(rawHeadersFrame(rawFieldSection(getHold)))
                    st.output.flushAndClose()
                    // three idle times with the request open: no GOAWAY
                    assertNull(withTimeoutOrNull(3.seconds) { c.goAwayReceived.first { it != null } }, "GOAWAY under an open request")
                    assertEquals(200, withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }.status)
                    release.complete(Unit)
                    st.input.readFullBody()
                }
                h3(port, keepAlive = true) { c ->
                    val wt =
                        http3Request("CONNECT", "server.test", "/wt") {
                            headers =
                                Http3Headers(listOf("origin" to "https://server.test"))
                        }
                    val session = withTimeout(10.seconds) { c.webTransport(wt) }
                    assertNull(withTimeoutOrNull(3.seconds) { c.goAwayReceived.first { it != null } }, "GOAWAY under an open session")
                    session.close(0, "done")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * `idleTimeout = null` turns both bounds off, and the default of 45 s sets both. The connection: beside the request that
     * looks, its job runs the wait for its idle time, or nothing. The body: a read of it under a clock of its own ends with
     * the bound once that clock is a day on, or still waits.
     */
    @Test fun withoutAnIdleTimeoutAnIdleConnectionStays() =
        h3ServerTest {
            for ((idle, coroutines, body) in listOf(Triple(45.seconds, 2, "timed out"), Triple(null, 1, "waits"))) {
                val engine = CompletableDeferred<KuicksilverApplicationEngine>()
                val (server, port) =
                    tlsServer(configure = { http3 { idleTimeout = idle } }) {
                        routing {
                            get("/") {
                                val connection =
                                    engine
                                        .await()
                                        .h3ListenersForProbe
                                        .single()
                                        .connections
                                        .children
                                        .single()
                                call.respondText("${connection.children.count { it.isActive }}")
                            }
                            post("/") { call.respondText(if (waitsForADay(call.request.receiveChannel())) "waits" else "timed out") }
                        }
                    }
                engine.complete(server.engine)
                try {
                    h3(port, keepAlive = true) { c ->
                        val r = withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }
                        assertEquals(
                            "$coroutines",
                            r.body.readFullBody().decodeToString(),
                            "coroutines of the connection with idleTimeout $idle",
                        )
                        val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                        val st = c.quic.openBidi()
                        st.output.writeFully(rawHeadersFrame(rawFieldSection(post + ("content-length" to "10"))))
                        try {
                            st.output.flush()
                        } catch (e: ClosedWriteChannelException) {
                            // the answer may be complete before this flush returns: the server then asks for no more of the body
                            // (RFC 9114 section 4.1)
                            assertEquals(Http3ErrorCode.NO_ERROR, (e.cause as? QuicException.StreamError.Stopped)?.code, "$e")
                        }
                        val frames = withTimeout(10.seconds) { rawFrames(st.input.readFullBody()) }
                        assertEquals(
                            listOf(body),
                            frames.filter { it.first == 0L }.map { it.second.decodeToString() },
                            "the read of a body that does not come, with idleTimeout $idle",
                        )
                        assertNull(c.goAwayReceived.value)
                    }
                } finally {
                    server.stop(100, 500)
                }
            }
        }

    /** Whether a read of [body], which gets nothing, still waits once every timer of a day has run (on virtual time). */
    private suspend fun waitsForADay(body: ByteReadChannel): Boolean =
        coroutineScope {
            val clock = TestCoroutineScheduler()
            val read = async(StandardTestDispatcher(clock)) { runCatching { body.awaitContent() } }
            clock.runCurrent()
            assertTrue(read.isActive, "the read ended at once")
            clock.advanceTimeBy(1.days)
            clock.runCurrent()
            read.isActive.also {
                read.cancel()
                clock.runCurrent()
            }
        }
}
