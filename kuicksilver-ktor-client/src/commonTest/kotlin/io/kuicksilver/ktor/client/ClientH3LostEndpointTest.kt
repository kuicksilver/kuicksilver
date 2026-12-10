// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.SocketDefunctException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotEquals
import kotlin.time.Duration.Companion.seconds

/**
 * The engine's QUIC endpoint loses its own socket while the client lives on: iOS takes the sockets of a suspended app
 * away (the sends and receives of the app that came back fail with ENOTCONN, EBADF or EPIPE: `SocketDefunctException`),
 * and by then the pooled connections have idled out. The next HTTP/3 connection leaves from a new endpoint.
 */
@OptIn(ExperimentalAtomicApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
class ClientH3LostEndpointTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** An endpoint's socket the test can take away: from then on every send fails as [failure] says. */
    private class TakenIo(
        private val d: DatagramIo,
    ) : DatagramIo by d {
        @kotlin.concurrent.Volatile var failure: (() -> Throwable)? = null

        /** Completed when the endpoint first met the failure. */
        val met = CompletableDeferred<Unit>()

        private fun check() {
            val f = failure ?: return
            met.complete(Unit)
            throw f()
        }

        override suspend fun send(batch: PacketBatch): Int {
            check()
            return d.send(batch)
        }

        override fun trySend(batch: PacketBatch): Int {
            check()
            return d.trySend(batch)
        }
    }

    private suspend fun eventually(condition: suspend () -> Boolean) = withTimeout(10.seconds) { while (!condition()) delay(10) }

    private class Sockets {
        val opened = AtomicReference(emptyList<TakenIo>())

        suspend fun open(local: InetSocketAddress): DatagramIo = TakenIo(DatagramIo.open(local)).also { io -> opened.update { it + io } }
    }

    /**
     * The endpoint's socket is gone and no connection is left on it: the next request binds a new endpoint and goes over
     * HTTP/3. Before, the engine kept the endpoint for its lifetime, and every later connection failed at once with
     * "the endpoint's socket is gone": `H3Only` requests failed until the process restarted, and `Auto` marked the
     * alternative broken and stayed on TCP.
     */
    @Test fun negative_aLostEndpointSocketIsReplacedForTheNextConnection() =
        h3Test {
            coroutineScope {
                val ep = h3Origin()
                val sockets = Sockets()
                try {
                    testClient(Http3Discovery.H3Only, engine = { http3 { endpointIoForTest = { sockets.open(it) } } }).use { c ->
                        val url = "https://127.0.0.1:${ep.localAddress.port}/"
                        val engine = c.engine as KuicksilverEngine
                        assertEquals("h3", c.get(url).bodyAsText())
                        val first = sockets.opened.load().single()
                        // the app was suspended: the system took the socket, and the connection on it is over
                        first.failure = { SocketDefunctException("Socket is not connected", 57) }
                        for (conn in engine.h3.dropConnectionsForTest()) conn.close()
                        withTimeout(10.seconds) { first.met.await() } // the endpoint tried to send and learned it
                        repeat(2) {
                            val r = withTimeout(20.seconds) { c.get(url) }
                            assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                            assertEquals("h3", r.bodyAsText())
                        }
                        val now = sockets.opened.load()
                        assertEquals(2, now.size, "one new endpoint, used by both requests")
                        assertNotEquals(first.localAddress.port, now[1].localAddress.port)
                        // the lost endpoint, with no connection left, is closed at the pool's next sweep, not kept for good
                        eventually {
                            engine.h3.evictExpired()
                            engine.h3.lostEndpointsForTest() == 0
                        }
                    }
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * Requests that meet the lost endpoint at the same time share its replacement: one new endpoint, not one each, and
     * neither forgets the endpoint the other has just bound.
     */
    @Test fun negative_concurrentRequestsShareTheReplacement() =
        h3Test {
            coroutineScope {
                val origins = listOf(h3Origin(), h3Origin(), h3Origin())
                val sockets = Sockets()
                try {
                    testClient(Http3Discovery.H3Only, engine = { http3 { endpointIoForTest = { sockets.open(it) } } }).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        val urls = origins.map { "https://127.0.0.1:${it.localAddress.port}/" }
                        assertEquals("h3", c.get(urls[0]).bodyAsText())
                        val first = sockets.opened.load().single()
                        first.failure = { SocketDefunctException("Socket is not connected", 57) }
                        for (conn in engine.h3.dropConnectionsForTest()) conn.close()
                        withTimeout(10.seconds) { first.met.await() }
                        val answers = withTimeout(20.seconds) { urls.map { url -> async { c.get(url).bodyAsText() } }.awaitAll() }
                        assertEquals(listOf("h3", "h3", "h3"), answers)
                        assertEquals(2, sockets.opened.load().size, "the three connections left from one new endpoint")
                    }
                } finally {
                    origins.forEach { it.close() }
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /**
     * An endpoint that ended altogether while the client lives (its socket failed for good, so its loop stopped) is
     * replaced the same way: the next connection leaves from a new one instead of failing with "endpoint is closing".
     */
    @Test fun negative_anEndedEndpointIsReplacedForTheNextConnection() =
        h3Test {
            coroutineScope {
                val ep = h3Origin()
                val sockets = Sockets()
                try {
                    testClient(Http3Discovery.H3Only, engine = { http3 { endpointIoForTest = { sockets.open(it) } } }).use { c ->
                        val url = "https://127.0.0.1:${ep.localAddress.port}/"
                        val engine = c.engine as KuicksilverEngine
                        val used = AtomicReference(emptyList<io.kuicksilver.http3.Http3Endpoint>())
                        engine.h3.endpointChosenForTest = { _, chosen -> used.update { if (chosen in it) it else it + chosen } }
                        assertEquals("h3", c.get(url).bodyAsText())
                        used.load().single().closeAndJoin()
                        engine.h3.dropConnectionsForTest()
                        val r = withTimeout(20.seconds) { c.get(url) }
                        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                        assertEquals("h3", r.bodyAsText())
                        assertEquals(2, used.load().size)
                        assertEquals(0, engine.h3.lostEndpointsForTest(), "an ended endpoint is not kept")
                    }
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }

    /** After `close()` nothing is replaced: the endpoints end with the client, and a call then fails as a closed client's. */
    @Test fun negative_aClosedClientBindsNoReplacement() =
        h3Test {
            coroutineScope {
                val ep = h3Origin()
                val sockets = Sockets()
                try {
                    val c = testClient(Http3Discovery.H3Only, engine = { http3 { endpointIoForTest = { sockets.open(it) } } })
                    val url = "https://127.0.0.1:${ep.localAddress.port}/"
                    assertEquals("h3", c.get(url).bodyAsText())
                    c.close()
                    withTimeout(20.seconds) { (c.engine as KuicksilverEngine).cleanup.join() }
                    assertFails { c.get(url) }
                    assertEquals(1, sockets.opened.load().size)
                } finally {
                    ep.close()
                    coroutineContext.job.children.forEach { it.cancel() }
                }
            }
        }
}
