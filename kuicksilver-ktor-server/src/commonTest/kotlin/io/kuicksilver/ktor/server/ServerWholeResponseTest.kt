// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * One rule over the three protocols: a client that has the whole response abandons nothing (RFC 9113 section 8.1, RFC 9114
 * section 4.1), though it never ends its request. Whatever it does then, the handler goes on after its `respond`, a later read of
 * the request's content fails and never ends as if the content were whole, and the call ends without a cause.
 *
 * The client here acts on the whole response, by when the server has long known that it went out: what the server makes of a
 * client that acts while the end is on its way is pinned by `H2WholeResponseTest` and, over HTTP/3, by `ResponseFinRaceTest`.
 */
class ServerWholeResponseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private enum class Leaves { ByCancel, ByNoError, ByClose }

    private val ended = EndedCalls()
    private val log = CapturedLog()

    /** The server knows what the client did; a protocol whose body read learns of it by itself completes it at once. */
    private val left = CompletableDeferred<Unit>()
    private val read = CompletableDeferred<Result<Int>>()
    private val active = CompletableDeferred<Boolean>()

    private suspend fun readToTheEnd(call: ApplicationCall): Int {
        val piece = ByteArray(16)
        val body = call.receiveChannel()
        var n = 0
        while (true) {
            val k = body.readAvailable(piece, 0, piece.size)
            if (k < 0) return n
            n += k
        }
    }

    private fun Application.goesOnAfterItsResponse() {
        routing {
            post("/") {
                call.respondText("ok")
                left.await()
                val outcome = runCatching { readToTheEnd(call) }
                active.complete(call.coroutineContext.isActive)
                read.complete(outcome)
            }
            get("/next") {
                left.complete(Unit)
                call.respondText("next")
            }
        }
    }

    private suspend fun assertGoesOn() {
        val outcome = withTimeout(10.seconds) { read.await() }
        val cause = ended.await(1).first()
        val seen = "the read of the body: $outcome, the call active: ${active.await()}, ended with $cause, the log ${log.callLines}"
        assertTrue(active.await(), seen)
        assertTrue(outcome.exceptionOrNull() is IOException, seen) // no cancellation, and not the end
        assertEquals(null, cause, seen)
        assertEquals(emptyList(), log.callLines, seen)
    }

    private fun overH1() =
        serverTest {
            val (server, port) = started()
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                val socket = tcp.tls(ServerFixtures.clientTls(alpn = listOf("http/1.1")))
                val input = socket.openReadChannel()
                val output = socket.openWriteChannel()
                output.writeStringUtf8("POST / HTTP/1.1\r\nHost: server.test\r\nContent-Length: 100\r\n\r\n0123456789")
                output.flush()
                val got = StringBuilder()
                withTimeout(10.seconds) { while (!got.endsWith("\r\n\r\nok")) got.append(input.readByte().toInt().toChar()) }
                left.complete(Unit)
                socket.close()
                assertGoesOn()
            } finally {
                server.stop(100, 500)
                selector.close()
            }
        }

    private fun overH2(leaves: Leaves) =
        serverTest {
            val (server, port) = started()
            left.complete(Unit)
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, POST, endStream = false)
                    raw.data(1, ByteArray(10), endStream = false)
                    assertNotNull(raw.await { it.stream == 1 && it.type <= RawFrame.HEADERS && it.endStream })
                    when (leaves) {
                        Leaves.ByCancel -> raw.rstStream(1, 0x8)
                        Leaves.ByNoError -> raw.rstStream(1, 0x0)
                        Leaves.ByClose -> raw.close()
                    }
                    assertGoesOn()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    private fun overH3(leaves: Leaves) =
        h3ServerTest {
            val (server, port) = started()
            val served = CompletableDeferred<Http3Connection>()
            server.engine.h3ConnectionForTest = { served.complete(it) }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                c.peerSettings.filterNotNull().first()
                val st = c.quic.openBidi()
                st.output.writeFully(rawHeadersFrame(rawFieldSection(POST)) + byteArrayOf(0, 10) + ByteArray(10))
                st.output.flush()
                withTimeout(10.seconds) { st.input.readFullBody() }
                when (leaves) {
                    Leaves.ByCancel, Leaves.ByNoError -> {
                        st.reset(if (leaves == Leaves.ByCancel) Http3ErrorCode.REQUEST_CANCELLED else Http3ErrorCode.NO_ERROR)
                        val next = c.quic.openBidi()
                        next.output.writeFully(rawHeadersFrame(rawFieldSection(RawH2Client.get("/next"))))
                        next.output.flushAndClose()
                        withTimeout(10.seconds) { next.input.readFullBody() }
                    }

                    Leaves.ByClose -> {
                        c.close()
                        withTimeout(10.seconds) { served.await().closed.await() }
                        left.complete(Unit)
                    }
                }
                assertGoesOn()
            } finally {
                ep.close()
                server.stop(100, 500)
            }
        }

    private suspend fun started() =
        tlsServer(configure = { observability { eventListener = ended.listener } }, log = log) { goesOnAfterItsResponse() }

    @Test fun negative_h1TheConnectionsEndAfterTheWholeResponseLeavesTheHandler() = overH1()

    @Test fun negative_h2ACancelAfterTheWholeResponseLeavesTheHandler() = overH2(Leaves.ByCancel)

    @Test fun negative_h2ANoErrorResetAfterTheWholeResponseLeavesTheHandler() = overH2(Leaves.ByNoError)

    @Test fun negative_h2TheConnectionsEndAfterTheWholeResponseLeavesTheHandler() = overH2(Leaves.ByClose)

    /** The wait for the end of a response that is on its way is bounded as every wait for a client that takes nothing. */
    @Test fun anH2ConnectionHasTheEnginesSendBound() =
        serverTest {
            val (server, port) = tlsServer(configure = { tcp { idleTimeout = 11.minutes } }) { }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    server.engine.h2Live.count
                        .first { it == 1 }
                    assertEquals(
                        listOf(11.minutes),
                        server.engine.h2Live
                            .live()
                            .map { it.sendBound },
                    )
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun negative_h3ACancelAfterTheWholeResponseLeavesTheHandler() = overH3(Leaves.ByCancel)

    @Test fun negative_h3ANoErrorResetAfterTheWholeResponseLeavesTheHandler() = overH3(Leaves.ByNoError)

    @Test fun negative_h3TheConnectionsEndAfterTheWholeResponseLeavesTheHandler() = overH3(Leaves.ByClose)

    private companion object {
        val POST = RawH2Client.get().map { if (it.first == ":method") ":method" to "POST" else it }
    }
}
