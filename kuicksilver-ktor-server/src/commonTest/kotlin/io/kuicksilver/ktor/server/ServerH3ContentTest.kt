// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpStatusCode
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.request.httpMethod
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.http3Request
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.receiveAborted
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** The content of the engine's HTTP/3 responses: what is sent, what is not, and how a response that cannot go out ends. */
class ServerH3ContentTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * A client whose request streams have [credit] bytes for a response it does not read, and which keeps its connection
     * alive with PINGs.
     */
    private suspend fun <T> h3(
        port: Int,
        credit: Long = 1024,
        block: suspend (Http3Connection) -> T,
    ): T {
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val quic =
                quicConfig {
                    keepAlive = 200.milliseconds
                    flowControl {
                        initialStreamWindow = credit
                        maxStreamWindow = maxOf(credit, maxStreamWindow)
                    }
                }
            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")), quic = quic)
            try {
                return block(c)
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    private suspend fun Http3Connection.rawGet(path: String): QuicStream {
        val st = quic.openBidi()
        val fields = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "server.test", ":path" to path)
        st.output.writeFully(rawHeadersFrame(rawFieldSection(fields)))
        st.output.flushAndClose()
        return st
    }

    private suspend fun assertCancelled(st: QuicStream) {
        val e = withTimeout(15.seconds) { assertNotNull(st.receiveAborted).await() }
        assertEquals(Http3ErrorCode.REQUEST_CANCELLED, assertIs<QuicException.StreamError.Reset>(e).code)
    }

    /**
     * A client that takes nothing of a response does not hold its handler: after the send-stall deadline the stream is
     * reset with H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1) and the call ends, as over HTTP/1.1 and HTTP/2. The
     * connection goes on.
     */
    @Test fun negative_aResponseTheClientTakesNothingOfEndsAtTheDeadline() =
        h3ServerTest {
            val ended = EndedCalls()
            val log = CapturedLog()
            val (server, port) =
                tlsServer(log = log, configure = {
                    sendStallTimeoutForTest = 1.seconds
                    observability { eventListener = ended.listener }
                }) {
                    routing {
                        get("/bytes") { call.respondBytes(ByteArray(100_000)) }
                        get("/writer") { call.respondBytesWriter { while (true) writeFully(ByteArray(100_000)) } }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                h3(port) { c ->
                    assertCancelled(c.rawGet("/bytes"))
                    ended.await(1)
                    assertCancelled(c.rawGet("/writer"))
                    val causes = ended.await(2)
                    assertTrue(causes.all { it != null }, "each call ends with the failure of its response: $causes")
                    val failures = log.lines.filter { it.cause != null }
                    assertEquals(emptyList(), failures, "a client that stopped reading is no failure of the application")
                    val r = withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }
                    assertEquals("ok", r.body.readFullBody().decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The deadline the engine gives its HTTP/3 connections: that of its TCP connections, never under 5 minutes. */
    @Test fun theSendStallDeadlineIsThatOfTheTcpConnections() =
        h3ServerTest {
            for ((idle, stall) in listOf(null to 5.minutes, 30.seconds to 5.minutes, 7.minutes to 7.minutes)) {
                val (server, _) = tlsServer(configure = { http3 { idleTimeout = idle } }) { }
                try {
                    val hosts = server.engine.h3Endpoints.map { it.serverHost }
                    assertEquals(listOf(stall), hosts.map { it?.sendStallTimeout }, "http3 { idleTimeout = $idle }")
                } finally {
                    server.stop(100, 500)
                }
            }
        }

    /**
     * A response without content (to HEAD, a 204, a 304) ends after its head: the application's writer does not run, as
     * over HTTP/1.1 and HTTP/2. The writer here never ends by itself.
     */
    @Test fun negative_aWriterDoesNotRunForAResponseWithoutContent() =
        h3ServerTest {
            val ended = EndedCalls()
            val ran = MutableStateFlow(emptyList<String>())
            val (server, port) =
                tlsServer(configure = { observability { eventListener = ended.listener } }) {
                    routing {
                        for (status in listOf(200, 204, 304)) {
                            route("/$status") {
                                handle {
                                    call.respondBytesWriter(status = HttpStatusCode.fromValue(status)) {
                                        ran.update { it + "${call.request.httpMethod.value} $status" }
                                        awaitCancellation()
                                    }
                                }
                            }
                        }
                    }
                }
            try {
                h3(port, credit = 65_536) { c ->
                    val requests = listOf("HEAD" to 200, "GET" to 204, "GET" to 304, "HEAD" to 204, "HEAD" to 304)
                    for ((n, r) in requests.withIndex()) {
                        val (method, status) = r
                        val response = withTimeout(10.seconds) { c.request(http3Request(method, "server.test", "/$status")) }
                        assertEquals(status, response.status)
                        assertEquals(0, response.body.readFullBody().size, "$method $status")
                        assertEquals(null, ended.await(n + 1).last(), "$method $status")
                    }
                    assertEquals(emptyList(), ran.value)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * `respondBytes` cancelled while its content waits for the client (an application's own time limit around it): the
     * response is abandoned after partial processing, so its stream is reset with H3_REQUEST_CANCELLED (RFC 9114 section
     * 4.1.1), never left without a FIN or a reset.
     */
    @Test fun negative_aRespondBytesCancelledMidwayResetsItsStream() =
        h3ServerTest {
            val cut = CompletableDeferred<Unit>()
            val ended = EndedCalls()
            val (server, port) =
                tlsServer(configure = { observability { eventListener = ended.listener } }) {
                    routing {
                        get("/cut") {
                            coroutineScope {
                                // more than the response's channel holds, so it is still writing when it is cancelled
                                val answer = launch { call.respondBytes(ByteArray(8 shl 20)) }
                                cut.await()
                                answer.cancelAndJoin()
                            }
                        }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                h3(port) { c ->
                    val st = c.rawGet("/cut")
                    // all the credit the stream has: the head went out, and content after it
                    withTimeout(10.seconds) { st.input.awaitContent(1024) }
                    cut.complete(Unit)
                    assertCancelled(st)
                    ended.await(1)
                    val r = withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }
                    assertEquals("ok", r.body.readFullBody().decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }
}
