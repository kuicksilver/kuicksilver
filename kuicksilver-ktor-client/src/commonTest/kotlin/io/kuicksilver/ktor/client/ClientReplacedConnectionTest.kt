// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A pooled HTTP/3 connection another one takes the place of: it finishes the requests it carries and then this client
 * closes it, whatever made the pool leave it (RFC 9114 section 5.2: "Clients will typically close the connection once [...]
 * idle"). Seen from the server's side ([RawH3Server]).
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

    /** A rejected request of an origin that shares another origin's connection (ADR-0018) leaves that connection to its own. */
    @Test fun negative_anotherOriginsConnectionStaysInThePoolAfterARejection() =
        test(engine = { pool { coalescing = true } }) { server, c, _ ->
            val own = "https://a.wild.test:${server.port}"
            assertEquals("0", c.text("$own/x"))
            assertEquals("1", c.text("https://b.wild.test:${server.port}/reject"))
            assertEquals("0", c.text("$own/x"), "a.wild.test keeps its connection")
            assertFalse(server.connection(0).closed)
        }
}
