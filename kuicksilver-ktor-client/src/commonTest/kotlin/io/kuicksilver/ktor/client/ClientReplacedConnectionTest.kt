// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.client.h3.H3Target
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.sleepForTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/**
 * How the pool ends an HTTP/3 connection. One another connection takes the place of finishes the requests it carries, and
 * then this client closes it, whatever made the pool leave it; every connection the pool closes gets a GOAWAY first (RFC
 * 9114 sections 3.3 and 5.2). Seen from the server's side ([RawH3Server]).
 */
class ClientReplacedConnectionTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A server whose `/held` answers "a", then "b" once [release] completes; `/reject` is rejected on connection 0. */
    private class Held {
        val release = CompletableDeferred<Unit>()
        val rejected = MutableStateFlow(0)

        suspend fun serve(
            connection: Int,
            r: Http3ServerRequest,
        ) {
            when {
                r.path == "/held" -> {
                    val w = r.respond(200)
                    w.output.writeFully("a".encodeToByteArray())
                    w.output.flush()
                    release.await()
                    w.output.writeFully("b".encodeToByteArray())
                    w.finish()
                }

                r.path == "/reject" && connection == 0 -> {
                    r.reset(Http3ErrorCode.REQUEST_REJECTED)
                    rejected.value++
                }

                else -> {
                    r.answer("$connection")
                }
            }
        }
    }

    private fun test(
        engine: KuicksilverEngineConfig.() -> Unit = {},
        block: suspend CoroutineScope.(RawH3Server, HttpClient, Held) -> Unit,
    ) = h3Test {
        val held = Held()
        RawH3Server.run(onRequest = { n, r -> held.serve(n, r) }) { server ->
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    engine()
                }).use { c -> block(server, c, held) }
            } finally {
                held.release.complete(Unit)
            }
        }
    }

    private suspend fun HttpClient.text(url: String): String {
        val r = get(url)
        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
        return r.bodyAsText()
    }

    /** A request to `/held` whose head has arrived; its body is the result. */
    private suspend fun CoroutineScope.heldCall(
        c: HttpClient,
        origin: String,
    ): Deferred<String> {
        val head = CompletableDeferred<Unit>()
        val call = async { c.prepareGet("$origin/held").execute { r -> head.complete(Unit).let { r.bodyAsText() } } }
        withTimeout(10.seconds) { head.await() }
        return call
    }

    private fun assertClosedByTheClient(end: QuicException) =
        assertTrue(
            end is QuicException.ConnectionLost.ApplicationClosed && end.initiator == Initiator.Peer &&
                end.code == Http3ErrorCode.NO_ERROR,
            "the client closed the connection with H3_NO_ERROR: $end",
        )

    /**
     * RFC 9114 section 4.1.1: a rejected request goes again, here on a new connection. The one that rejected it carries
     * nothing more, so the client closes it.
     */
    @Test fun aConnectionThatRejectedARequestIsClosed() =
        test { server, c, _ ->
            assertEquals("1", c.text("https://server.test:${server.port}/reject"))
            assertClosedByTheClient(server.connection(0).ended())
            assertFalse(server.connection(1).closed, "the new connection serves on")
        }

    /** The same with another request in flight on it: that one finishes first, and new requests take the new connection. */
    @Test fun aConnectionThatRejectedARequestFinishesItsOthersFirst() =
        test { server, c, held ->
            val origin = "https://server.test:${server.port}"
            val slow = heldCall(c, origin)
            assertEquals("1", c.text("$origin/reject"))
            assertEquals("1", c.text("$origin/x"), "new requests take the new connection")
            assertFalse(server.connection(0).closed, "it carries a request")
            assertEquals(2, (c.engine as KuicksilverEngine).h3.connectionsForProbe(), "the pool still knows both")
            held.release.complete(Unit)
            assertEquals("ab", slow.await())
            assertClosedByTheClient(server.connection(0).ended())
        }

    /**
     * The device slept past the idle timeout, so the server dropped the pooled connection long ago (RFC 9000 section 10.1):
     * the next request goes on a new one at once, not into the old one, whatever its method and body.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun negative_noRequestGoesOnAConnectionTheDeviceSleptThrough() =
        test { server, c, _ ->
            val origin = "https://server.test:${server.port}"
            assertEquals("0", c.text("$origin/x"))
            c.pool
                .connectionsForTest()
                .single()
                .quic
                .sleepForTest(1.hours, server.connection(0).quic)
            assertEquals("1", c.text("$origin/x"))
            c.pool
                .connectionsForTest()
                .single { !it.quic.closed.isCompleted }
                .quic
                .sleepForTest(1.hours, server.connection(1).quic)
            val streamed =
                object : OutgoingContent.WriteChannelContent() {
                    override suspend fun writeTo(channel: ByteWriteChannel) = channel.writeFully("once".encodeToByteArray())
                }
            assertEquals("2", c.post("$origin/x") { setBody(streamed) }.bodyAsText(), "a body that can be read once goes too")
        }

    /** A rejected request of an origin that shares another origin's connection (ADR-0018) leaves that connection to its own. */
    @Test fun negative_anotherOriginsConnectionStaysInThePoolAfterARejection() =
        test(engine = { pool { coalescing = true } }) { server, c, _ ->
            val own = "https://a.wild.test:${server.port}"
            assertEquals("0", c.text("$own/x"))
            assertEquals("1", c.text("https://b.wild.test:${server.port}/reject"))
            assertEquals("0", c.text("$own/x"), "a.wild.test keeps its connection")
            assertFalse(server.connection(0).closed)
        }

    /**
     * A request that looked the connection up before another one's rejection made the pool leave it goes on the new one: the
     * old one still carries a request, but takes no more.
     */
    @Test fun negative_noRequestJoinsAConnectionThePoolLeft() =
        test { server, c, held ->
            val origin = "https://server.test:${server.port}"
            val slow = heldCall(c, origin)
            val first = c.pool.connectionsForTest().single()
            c.pool.beforeCountForTest = { conn ->
                if (conn === first) {
                    c.pool.beforeCountForTest = null
                    assertEquals("1", c.text("$origin/reject"))
                }
            }
            assertEquals("1", c.text("$origin/x"))
            held.release.complete(Unit)
            assertEquals("ab", slow.await())
        }

    /**
     * The pool's closes stop before their GOAWAY until [go] completes: a connection the pool has begun to close is still
     * open for that long.
     */
    private fun HttpClient.holdCloses(go: CompletableDeferred<Unit>) {
        pool.closingForTest = { go.await() }
    }

    /** A request that looked a connection up before the pool began to close it goes on another one. */
    @Test fun negative_noRequestJoinsAConnectionThatIsBeingClosed() =
        test(engine = { pool { maxConnectionLifetime = 1.hours } }) { server, c, held ->
            val origin = "https://server.test:${server.port}"
            val slow = heldCall(c, origin)
            val first = c.pool.connectionsForTest().single()
            val go = CompletableDeferred<Unit>()
            c.holdCloses(go)
            c.pool.beforeCountForTest = { conn ->
                if (conn === first) {
                    c.pool.beforeCountForTest = null
                    c.pool.clock.aheadForTest = 2.hours.inWholeMilliseconds
                    assertEquals("1", c.text("$origin/x"), "replaces the first connection")
                    val released = c.pool.releasesForTest.value
                    held.release.complete(Unit)
                    assertEquals("ab", slow.await(), "the last request of the first connection")
                    withTimeout(10.seconds) { c.pool.releasesForTest.first { it > released } }
                }
            }
            assertEquals("1", c.text("$origin/x"))
            assertFalse(server.connection(0).closed, "its close is still held")
            go.complete(Unit)
            assertClosedByTheClient(server.connection(0).ended())
            assertEquals("1", c.text("$origin/x"))
        }

    /** The same for the connection a request to an endpoint of HTTPS records set up for itself. */
    @Test fun negative_aRecordsRequestJoinsNoConnectionThatIsBeingClosed() =
        test(engine = {
            pool { maxConnectionLifetime = 1.hours }
            alternativeInRecords()
        }) { server, c, _ ->
            val url = "https://server.test:${server.port}/x"
            val go = CompletableDeferred<Unit>()
            c.holdCloses(go)
            val engine = c.engine as KuicksilverEngine
            engine.h3AloneHandshakeDoneForTest = {
                engine.h3AloneHandshakeDoneForTest = null
                c.pool.clock.aheadForTest = 2.hours.inWholeMilliseconds
                assertEquals("1", c.text(url), "replaces the first connection, which carries nothing yet")
            }
            assertEquals("1", c.text(url))
            assertFalse(server.connection(0).closed, "its close is still held")
            go.complete(Unit)
            assertClosedByTheClient(server.connection(0).ended())
        }

    /** The origin's HTTPS records name an endpoint reached over QUIC alone. */
    private fun KuicksilverEngineConfig.alternativeInRecords() {
        network {
            httpsRecords =
                HttpsRecordsForTest { name ->
                    listOf(SvcbRecord(1, "alt.test", listOf("h3"), true, null, emptyList(), emptyList(), 300, name))
                }
        }
    }

    private val HttpClient.pool get() = (engine as KuicksilverEngine).h3

    /** The server's connection number [index] got this client's GOAWAY: 0, it accepts no pushes (RFC 9114 section 5.2). */
    private suspend fun RawH3Server.assertGoAway(index: Int) {
        val h3 = withTimeout(10.seconds) { connection(index).h3.await() }
        assertEquals(0L, withTimeout(10.seconds) { h3.goAwayReceived.first { it != null } }, "connection $index")
    }

    /**
     * `closeHttp3Connections()` takes every connection out of use, also one a new connection replaced (its lifetime ended)
     * that still carries a request: it gets the GOAWAY too, and finishes that request.
     */
    @Test fun closeHttp3ConnectionsReachesAReplacedConnection() =
        test(engine = { pool { maxConnectionLifetime = 1.hours } }) { server, c, held ->
            val origin = "https://server.test:${server.port}"
            val slow = heldCall(c, origin)
            c.pool.clock.aheadForTest = 2.hours.inWholeMilliseconds
            assertEquals("1", c.text("$origin/x"))
            c.closeHttp3Connections()
            server.assertGoAway(1)
            server.assertGoAway(0)
            assertFalse(server.connection(0).closed, "it carries a request")
            held.release.complete(Unit)
            assertEquals("ab", slow.await())
            assertClosedByTheClient(server.connection(0).ended())
        }

    /** A request that looked such a connection up before the call is not counted on it after: it goes on a new one. */
    @Test fun negative_noRequestJoinsAReplacedConnectionAfterCloseHttp3Connections() =
        test(engine = { pool { maxConnectionLifetime = 1.hours } }) { server, c, held ->
            val origin = "https://server.test:${server.port}"
            val slow = heldCall(c, origin)
            val first = c.pool.connectionsForTest().single()
            c.pool.beforeCountForTest = { conn ->
                if (conn === first) {
                    c.pool.beforeCountForTest = null
                    c.pool.clock.aheadForTest = 2.hours.inWholeMilliseconds
                    assertEquals("1", c.text("$origin/x"), "replaces the first connection")
                    c.closeHttp3Connections()
                }
            }
            assertEquals("2", c.text("$origin/x"), "looked the first one up, sent on neither closed one")
            held.release.complete(Unit)
            assertEquals("ab", slow.await())
        }

    /** One replaced after the server's GOAWAY that still carries a request is reached too. */
    @Test fun closeHttp3ConnectionsReachesAConnectionReplacedAfterItsGoAway() =
        test { server, c, held ->
            val origin = "https://server.test:${server.port}"
            val slow = heldCall(c, origin)
            val first = c.pool.connectionsForTest().single()
            server.connection(0).goAway(this)
            withTimeout(10.seconds) { first.goAwayReceived.first { it != null } }
            assertEquals("1", c.text("$origin/x"))
            c.closeHttp3Connections()
            server.assertGoAway(0)
            held.release.complete(Unit)
            assertEquals("ab", slow.await())
        }

    /** RFC 9114 section 3.3: a side that chooses to close "SHOULD first send a GOAWAY frame": here for idleness. */
    @Test fun anIdleConnectionIsSentGoAwayBeforeItsClose() =
        test(engine = { pool { idleTimeout = 1.hours } }) { server, c, _ ->
            assertEquals("0", c.text("https://server.test:${server.port}/x"))
            c.pool.clock.aheadForTest = 2.hours.inWholeMilliseconds
            c.pool.evictExpired()
            assertClosedByTheClient(server.connection(0).ended())
            server.assertGoAway(0)
        }

    /** The same for a replaced connection, as its last request ends. */
    @Test fun aReplacedConnectionIsSentGoAwayBeforeItsClose() =
        test { server, c, held ->
            val origin = "https://server.test:${server.port}"
            val slow = heldCall(c, origin)
            assertEquals("1", c.text("$origin/reject"))
            held.release.complete(Unit)
            assertEquals("ab", slow.await())
            assertClosedByTheClient(server.connection(0).ended())
            server.assertGoAway(0)
        }

    /** The same for the client's own close. */
    @Test fun aClosedClientSendsGoAwayFirst() =
        test { server, c, _ ->
            assertEquals("0", c.text("https://server.test:${server.port}/x"))
            c.close()
            assertClosedByTheClient(server.connection(0).ended())
            server.assertGoAway(0)
        }

    /**
     * `pool { maxConnectionLifetime }` holds for an endpoint of HTTPS records reached over QUIC alone, whose requests are
     * handed the open connection directly: one past its lifetime takes no new request, it is replaced and closed.
     */
    @Test fun negative_aRecordsConnectionPastItsLifetimeTakesNoRequest() =
        test(engine = {
            pool { maxConnectionLifetime = 1.hours }
            alternativeInRecords()
        }) { server, c, _ ->
            val url = "https://server.test:${server.port}/x"
            assertEquals("0", c.text(url))
            assertEquals("0", c.text(url), "reused within its lifetime")
            c.pool.clock.aheadForTest = 2.hours.inWholeMilliseconds
            assertEquals("1", c.text(url))
            assertClosedByTheClient(server.connection(0).ended())
        }

    /**
     * A connection past its lifetime is no established one for the protocol race either: the next request sets one up as
     * the first did, with TCP as its way out, instead of waiting for the new QUIC handshake alone. Nor does a WebSocket
     * count on it.
     */
    @Test fun negative_theRaceTakesNoConnectionPastItsLifetimeForAnEstablishedOne() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.Auto, engine = {
                    pool { maxConnectionLifetime = 1.hours }
                    http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                }).use { c ->
                    val target = H3Target("127.0.0.1", "127.0.0.1", port)

                    suspend fun reason(): ProtocolReason? {
                        val r = c.get("https://127.0.0.1:$port/")
                        r.bodyAsText()
                        return r.kuicksilverDiagnostics?.reason
                    }
                    reason() // learns the alternative
                    val fresh = reason()
                    assertEquals(ProtocolReason.ExistingConnection, reason())
                    val first = c.pool.connectionsForTest().single()
                    withTimeout(10.seconds) { first.peerSettings.first { it != null } }
                    assertTrue(c.pool.canConnectProtocol(target))
                    c.pool.clock.aheadForTest = 2.hours.inWholeMilliseconds
                    assertFalse(c.pool.canConnectProtocol(target))
                    assertEquals(fresh, reason())
                    withTimeout(10.seconds) { first.closed.await() }
                }
            } finally {
                server.stopSuspend(100, 500)
            }
        }
}
