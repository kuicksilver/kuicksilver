// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.kuicksilver.http3.UdpProxy
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.ktor.server.connectUdp
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.SocketDefunctException
import io.kuicksilver.quic.wasHandshakeConfirmed
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.job
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * [io]'s next batch, or the failure [taken] completes with: a socket the system takes away fails its receive under way, as
 * the sockets of an iOS app that comes back do.
 */
internal suspend fun receiveUntilTaken(
    io: DatagramIo,
    into: PacketBatch,
    taken: CompletableDeferred<Throwable>,
): Int =
    coroutineScope {
        val batch = async { io.receive(into) }
        val failure =
            select {
                batch.onAwait { null }
                taken.onAwait { it }
            }
        if (failure == null) {
            batch.await()
        } else {
            batch.cancelAndJoin()
            throw failure
        }
    }

/** An endpoint's socket the test can take away: from then on every send fails as [failure] says. */
internal class TakenIo(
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

    private val taken = CompletableDeferred<Throwable>()

    override suspend fun receive(into: PacketBatch): Int = receiveUntilTaken(d, into, taken)

    /** The system takes the socket now: its receive under way fails, and so does every send from here on. */
    fun take() {
        failure = { SocketDefunctException("Socket is not connected", 57) }
        taken.complete(SocketDefunctException("Socket is not connected", 57))
    }
}

/**
 * The engine's QUIC endpoint loses its own socket while the client lives on: iOS takes the sockets of a suspended app
 * away (the sends and receives of the app that came back fail with ENOTCONN, EBADF or EPIPE: `SocketDefunctException`),
 * and by then the pooled connections have idled out. The next HTTP/3 connection leaves from a new endpoint.
 */
@OptIn(
    ExperimentalAtomicApi::class,
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
)
class ClientH3LostEndpointTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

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

    /** One idle connection that cannot be closed leaves neither the others open nor an endpoint without a socket behind. */
    @Test fun aFailingCloseInAnEvictionPassLeavesNothingElseOpen() =
        h3Test {
            coroutineScope {
                val origins = List(3) { h3Origin() }
                val sockets = Sockets()
                try {
                    testClient(Http3Discovery.H3Only, engine = { http3 { endpointIoForTest = { sockets.open(it) } } }).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        for (ep in origins) c.get("https://127.0.0.1:${ep.localAddress.port}/").bodyAsText()
                        val open = engine.h3.connectionsForTest()
                        assertEquals(3, open.size)
                        val closing = AtomicReference(emptyList<io.kuicksilver.http3.Http3Connection>())
                        engine.h3.beforeCloseForTest = { conn ->
                            closing.update { it + conn }
                            if (closing.load().size == 1) throw IllegalStateException("close fails (test)")
                        }
                        engine.h3.clock.aheadForTest = 3_600_000
                        val e = assertFailsWith<IllegalStateException> { engine.h3.evictExpired() }
                        assertEquals("close fails (test)", e.message, "the reaper names it")
                        for (conn in open - closing.load().first()) withTimeout(10.seconds) { conn.closed.await() }
                        assertEquals(3, closing.load().size)
                        engine.h3.beforeCloseForTest = null
                        closing.load().first().close()
                    }
                } finally {
                    for (ep in origins) ep.close()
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

    /** A server whose `/hold` answers over TCP at once and over HTTP/3 only once [release] completes. */
    private class Holding {
        val held = MutableStateFlow(0)
        val release = CompletableDeferred<Unit>()

        suspend fun server() =
            testServer {
                routing {
                    get("/") { call.respondText(call.request.httpVersion) }
                    route("/hold") {
                        handle {
                            if (call.request.httpVersion == "HTTP/3") {
                                held.update { it + 1 }
                                release.await()
                            }
                            call.respondText(call.request.httpVersion)
                        }
                    }
                }
            }
    }

    /** The marks the engine reported. */
    private class Marks : KuicksilverEventListener() {
        val broken = MutableStateFlow(0)

        override fun altSvcMarkedBroken(
            origin: String,
            alternative: String,
        ) {
            broken.update { it + 1 }
        }
    }

    private fun withServer(
        mode: Http3Discovery,
        listener: KuicksilverEventListener? = null,
        block: suspend CoroutineScope.(c: HttpClient, origin: String, sockets: Sockets, server: Holding) -> Unit,
    ) = h3Test {
        val holding = Holding()
        val (server, port) = holding.server()
        val sockets = Sockets()
        try {
            testClient(mode, engine = {
                listener?.let { observability { eventListener = it } }
                http3 {
                    expert { raceHeadStart = RaceHeadStart.NoRace }
                    endpointIoForTest = { sockets.open(it) }
                }
            }).use { c -> coroutineScope { block(c, "https://127.0.0.1:$port", sockets, holding) } }
        } finally {
            holding.release.complete(Unit)
            server.stopSuspend(100, 500)
        }
    }

    /**
     * The app was away for less than the idle timeout: the pooled connection is still open, and its socket is gone. The next
     * request does not go on it: it gets a connection of its own, over HTTP/3, from a new socket.
     */
    @Test fun negative_aPooledConnectionWithoutItsSocketTakesNoRequest() =
        withServer(Http3Discovery.H3Only) { c, origin, sockets, _ ->
            assertEquals("HTTP/3", c.get("$origin/").bodyAsText())
            val first =
                (c.engine as KuicksilverEngine)
                    .h3
                    .connectionsForTest()
                    .single()
            sockets.opened
                .load()
                .single()
                .take()
            assertIs<QuicException.ConnectionLost.NoViablePath>(withTimeout(10.seconds) { first.quic.closed.await() })
            assertEquals("HTTP/3", withTimeout(10.seconds) { c.get("$origin/").bodyAsText() })
            assertEquals(2, sockets.opened.load().size)
        }

    /** Without a way to another socket the calls on the connection fail at once: nothing can reach them any more. */
    @Test fun negative_callsOnAConnectionWithoutItsSocketFailAtOnce() =
        withServer(Http3Discovery.H3Only) { c, origin, sockets, server ->
            val calls = listOf(async { runCatching { c.get("$origin/hold") } }, async { runCatching { c.post("$origin/hold") } })
            withTimeout(10.seconds) { server.held.first { it == 2 } }
            sockets.opened
                .load()
                .single()
                .take()
            for (r in withTimeout(10.seconds) { calls.awaitAll() }) {
                val e = assertNotNull(r.exceptionOrNull())
                assertTrue(generateSequence(e) { it.cause }.any { it is SocketDefunctException }, "$e")
            }
            assertEquals("HTTP/3", withTimeout(10.seconds) { c.get("$origin/").bodyAsText() })
        }

    /**
     * A socket this device lost says nothing about the server's HTTP/3: a call that goes on over TCP leaves the alternative
     * as it was, and the next one is over HTTP/3 again.
     */
    @Test fun negative_aLostSocketDoesNotMarkTheAlternativeBroken() {
        val marks = Marks()
        withServer(Http3Discovery.Auto, marks) { c, origin, sockets, server ->
            assertEquals("HTTP/1.1", c.get("$origin/").bodyAsText()) // learns the alternative
            assertEquals("HTTP/3", c.get("$origin/").bodyAsText())
            val call = async { c.get("$origin/hold") }
            withTimeout(10.seconds) { server.held.first { it == 1 } }
            sockets.opened
                .load()
                .single()
                .take()
            val r = withTimeout(10.seconds) { call.await() }
            assertEquals("HTTP/1.1", r.bodyAsText())
            assertEquals("HTTP/3", withTimeout(10.seconds) { c.get("$origin/").bodyAsText() })
            assertEquals(0, marks.broken.value, "${r.kuicksilverDiagnostics}")
            assertEquals(2, sockets.opened.load().size)
        }
    }

    /**
     * The loss right as the connection is handed out, before anything watches it: still found, and the connection ends for
     * it, with whatever waits on it, before any request asks for its socket. The request that made the connection is held
     * until then: it would find the socket gone itself and have the pool close the connection, which is an end too.
     */
    @Test fun negative_aSocketLostAsTheSetupEndsIsNoticed() =
        withServer(Http3Discovery.H3Only) { c, origin, sockets, _ ->
            val pool = (c.engine as KuicksilverEngine).h3
            val lost = AtomicReference<QuicConnection?>(null)
            pool.setupDoneForTest = {
                if (lost.load() == null) {
                    val quic = pool.connectionsForTest().single().quic
                    lost.store(quic)
                    withTimeout(10.seconds) { while (quic.wasHandshakeConfirmed() != true) delay(1) }
                    val seen = async(start = CoroutineStart.UNDISPATCHED) { quic.pathEvents.first { it is PathEvent.SocketLost } }
                    sockets.opened
                        .load()
                        .single()
                        .take()
                    withTimeout(10.seconds) { seen.await() }
                }
            }
            val ends = AtomicReference(emptyList<QuicException.ConnectionLost>())
            pool.beforeCountForTest = { conn ->
                if (conn.quic === lost.load()) {
                    val end = withTimeout(10.seconds) { conn.quic.closed.await() }
                    ends.update { it + end }
                }
            }
            assertEquals("HTTP/3", withTimeout(20.seconds) { c.get("$origin/").bodyAsText() })
            assertIs<QuicException.ConnectionLost.NoViablePath>(ends.load().single())
            assertEquals(2, sockets.opened.load().size)
        }

    /**
     * The connection to a CONNECT-UDP proxy loses its socket: the connection through its tunnel ends with it, and the next
     * request goes through a new tunnel.
     */
    @Test fun negative_aTunnelWhoseSocketIsGoneTakesNoRequest() =
        h3Test {
            val proxy =
                UdpProxy(
                    UdpProxyConfig(
                        targetFilter = UdpTargetFilter.addresses("127.0.0.1"),
                        refuseOwnAddresses = false,
                        packetTooBig = false,
                        socketFactory = { DatagramIo.open(InetSocketAddress("127.0.0.1", 0)) },
                    ),
                )
            val target = Holding()
            val (targetServer, targetPort) = target.server()
            val (proxyServer, proxyPort) = testServer(configure = { http3 { connectUdp = true } }) { routing { connectUdp(proxy) } }
            val sockets = Sockets()
            try {
                testClient(Http3Discovery.Auto, engine = {
                    proxies { connectUdp = ConnectUdpProxy(UdpProxyTemplate.wellKnown("127.0.0.1:$proxyPort")) }
                    http3 { endpointIoForTest = { sockets.open(it) } }
                }).use { c ->
                    assertEquals("HTTP/3", c.get("https://127.0.0.1:$targetPort/").bodyAsText())
                    coroutineScope {
                        val call = async { runCatching { c.get("https://127.0.0.1:$targetPort/hold") } }
                        withTimeout(10.seconds) { target.held.first { it == 1 } }
                        sockets.opened
                            .load()
                            .single()
                            .take()
                        assertTrue(withTimeout(10.seconds) { call.await() }.isFailure)
                    }
                    assertEquals("HTTP/3", withTimeout(10.seconds) { c.get("https://127.0.0.1:$targetPort/").bodyAsText() })
                    assertEquals(2, sockets.opened.load().size)
                }
            } finally {
                target.release.complete(Unit)
                proxyServer.stop(100, 500)
                targetServer.stop(100, 500)
            }
        }

    /**
     * WebTransport sessions, on the pool's connection and on an extra one of their own, end at once with the socket, and the
     * next session opens on a new connection.
     */
    @Test fun negative_sessionsEndWithTheSocketUnderThem() =
        h3Test {
            val (server, port) =
                testServer(configure = {
                    http3 {
                        webTransport {
                            enabled = true
                            maxSessionsPerConnection = 1
                        }
                    }
                }) { routing { webTransport("/wt") { it.closed.await() } } }
            val sockets = Sockets()
            try {
                testClient(Http3Discovery.H3Only, engine = { http3 { endpointIoForTest = { sockets.open(it) } } }).use { c ->
                    val url = "https://127.0.0.1:$port/wt"
                    val sessions = List(2) { c.webTransport(url) }
                    val pool = (c.engine as KuicksilverEngine).h3
                    assertEquals(2, pool.connectionsForProbe(), "the second session on an extra connection")
                    sockets.opened
                        .load()
                        .single()
                        .take()
                    withTimeout(10.seconds) { for (s in sessions) runCatching { s.closed.await() } }
                    withTimeout(10.seconds) { c.webTransport(url) }.close()
                    assertEquals(2, sockets.opened.load().size)
                }
            } finally {
                server.stopSuspend(100, 500)
            }
        }
}
