// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The client's side of GOAWAY (RFC 9114 section 5.2), seen from the server's QUIC connection: "Upon receipt of a GOAWAY
 * frame, the client MUST NOT send new requests on the connection", and once it carries nothing more the client closes it.
 * In each test call A's response is held open on the first connection (so it is not idle), the server sends GOAWAY
 * there, and call B follows; the server counts the request streams of each connection.
 */
@OptIn(ExperimentalAtomicApi::class)
class ClientGoAwayTest {
    /**
     * B starts once the client has the GOAWAY: it goes on a new connection without a repeat (the pool never hands out the
     * first one: no retry event), the server sees A's request stream only on the first connection, and once A's body ends
     * the client closes that connection with H3_NO_ERROR itself (the server's fallback close would be its own, later).
     */
    @Test fun negative_aConnectionThatGotGoAwayCarriesNoNewRequestAndClosesOnceIdle() =
        goAwayTest { s, c, engine, url ->
            s.goAwayOnTheFirst(engine)
            val b = c.get(url)
            assertEquals(HttpProtocolVersion.HTTP_3_0, b.version, "B over HTTP/3")
            assertEquals("ok", b.bodyAsText())
            assertEquals(0, s.retries.load(), "B was never handed the connection that got GOAWAY (no repeat)")
            s.assertBOnASecondConnection()
            s.releaseA.complete(Unit)
            assertEquals("ab", s.a.await(), "A's body, whole")
            // idle now: the client closes it, H3_NO_ERROR
            val end =
                withTimeout(10.seconds) {
                    s.accepted
                        .load()[0]
                        .first.closed
                        .await()
                }
            assertTrue(
                end is QuicException.ConnectionLost.ApplicationClosed &&
                    end.initiator == Initiator.Peer &&
                    end.code == Http3ErrorCode.NO_ERROR,
                "the client closed the idle connection with H3_NO_ERROR: $end",
            )
        }

    /**
     * The GOAWAY comes after the pool handed the first connection to B and before B's request went out (the hook between
     * the two): the request is refused unsent on that connection (RequestNotProcessed, never sent) and repeated once on a
     * new one, and the server sees none of it on the first connection. The session refuses it twice over: before opening
     * a stream, and again once it has one (that second check alone gives the pool the same refusal, so the first is pinned
     * by the HTTP/3 module's own GOAWAY tests, on an idle connection).
     */
    @Test fun negative_aRequestWhoseConnectionGotGoAwayAfterItWasHandedOutIsSentOnANewOne() =
        goAwayTest { s, c, engine, url ->
            val armed = AtomicBoolean(true)
            engine.h3.afterAcquireForTest = { if (armed.exchange(false)) s.goAwayOnTheFirst(engine) }
            val b = c.get(url)
            assertEquals(false, armed.load(), "B was handed a connection, then got the GOAWAY")
            assertEquals(HttpProtocolVersion.HTTP_3_0, b.version, "B over HTTP/3")
            assertEquals("ok", b.bodyAsText())
            assertEquals(1, s.retries.load(), "B refused unsent on the first connection, then repeated once")
            s.assertBOnASecondConnection()
            s.releaseA.complete(Unit)
            assertEquals("ab", s.a.await(), "A's body, whole")
        }

    private class GoAwayServer(
        private val serving: CoroutineScope,
    ) {
        // per server connection, in the order accepted: its QUIC connection and the request streams it saw
        val accepted = AtomicReference(emptyList<Pair<QuicConnection, AtomicInt>>())
        val firstH3 = CompletableDeferred<Http3Connection>()
        val releaseA = CompletableDeferred<Unit>()
        val retries = AtomicInt(0)
        lateinit var a: Deferred<String>

        /** The server's GOAWAY on the first connection, and the client's first connection has it. */
        suspend fun goAwayOnTheFirst(engine: KuicksilverEngine) {
            val pooled = engine.h3.connectionsForTest()
            assertEquals(1, pooled.size, "A's connection, pooled")
            serving.launch { withTimeout(10.seconds) { firstH3.await() }.goAway() }
            withTimeout(10.seconds) { pooled.single().goAwayReceived.first { it != null } }
        }

        fun assertBOnASecondConnection() {
            val conns = accepted.load()
            assertEquals(2, conns.size, "B on a new connection")
            assertEquals(1, conns[0].second.load(), "request streams on the connection that got GOAWAY: A's only")
            assertEquals(1, conns[1].second.load(), "request streams on the new connection: B's")
        }
    }

    /**
     * A server on a QUIC endpoint whose connections count their request streams (client-initiated bidirectional, RFC 9000
     * section 2.1) and answer each request "ok", but for the first request of the first connection: A, whose body is "a",
     * then "b" once [GoAwayServer.releaseA]. [block] runs once A's response head arrived, its client counting retry events.
     */
    private fun goAwayTest(block: suspend (GoAwayServer, HttpClient, KuicksilverEngine, String) -> Unit) {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        clientTest {
            val q = quicServer("h3")
            val serving = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val s = GoAwayServer(serving)
            try {
                serving.launch {
                    while (true) {
                        val raw = q.accept()
                        val streams = AtomicInt(0)
                        val counted =
                            object : QuicConnection by raw {
                                override suspend fun acceptStream(): QuicStream =
                                    raw.acceptStream().also { if (it.id % 4 == 0L) streams.addAndFetch(1) }
                            }
                        s.accepted.update { it + (raw to streams) }
                        val h3 = Http3Connection.server(counted)
                        val first = AtomicBoolean(s.firstH3.complete(h3))
                        launch {
                            runCatching {
                                while (true) {
                                    val r = h3.acceptRequest()
                                    val isA = first.exchange(false)
                                    launch {
                                        runCatching {
                                            val w = r.respond(200)
                                            if (isA) {
                                                w.output.writeFully("a".encodeToByteArray())
                                                w.output.flush()
                                                s.releaseA.await()
                                                w.output.writeFully("b".encodeToByteArray())
                                            } else {
                                                w.output.writeFully("ok".encodeToByteArray())
                                            }
                                            w.finish()
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                val port = q.localAddress.port
                testClient(Http3Discovery.H3Only, engine = {
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun retry(
                                    request: io.ktor.client.request.HttpRequestData,
                                    attempt: Int,
                                    cause: Throwable,
                                ) {
                                    s.retries.addAndFetch(1)
                                }
                            }
                    }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val url = "https://server.test:$port/"
                    coroutineScope {
                        val headers = CompletableDeferred<HttpProtocolVersion>()
                        s.a = async { c.prepareGet(url).execute { r -> headers.complete(r.version).let { r.bodyAsText() } } }
                        assertEquals(HttpProtocolVersion.HTTP_3_0, withTimeout(10.seconds) { headers.await() }, "A over HTTP/3")
                        block(s, c, engine, url)
                    }
                }
            } finally {
                s.releaseA.complete(Unit)
                serving.cancel()
                q.close()
            }
        }
    }
}
