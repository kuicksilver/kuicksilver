// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.engine.http
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.WebTransportCloseInfo
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.testkit.steppedTest
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.readString
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/** `HttpClient.webTransport`: WebTransport sessions on the engine's pooled HTTP/3 connections (RFC 9114 section 3.3). */
class ClientWebTransportTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * A WebTransport session takes the host as a request does: one that platforms read differently is refused before any
     * connection (the JDK reads `::ffff:010.0.0.1` as 10.0.0.1, the native stack refuses it), and the network is looked at
     * first, a throwing `networkId` failing the session as it fails an HTTP/3 request.
     */
    @Test fun negative_aWebTransportSessionTakesTheHostAndTheNetworkAsARequestDoes() =
        clientTest {
            testClient(Http3Discovery.H3Only).use { c ->
                for (host in listOf("0x7f.1", "010.0.0.1", "4294967296")) {
                    val e = assertFailsWith<kotlinx.io.IOException>(host) { c.webTransport("https://$host:9/wt") }
                    assertTrue("every platform reads alike" in e.message.orEmpty(), "$host: $e")
                }
                for (host in listOf("[::ffff:010.0.0.1]", "[::ffff:0127.0.0.1]")) {
                    val e = assertFailsWith<kotlinx.io.IOException>(host) { c.webTransport("https://$host:9/wt") }
                    assertTrue("is not an IP address" in e.message.orEmpty(), "$host: $e")
                }
            }
            testClient(Http3Discovery.H3Only, engine = { network { networkId = { error("no network") } } }).use { c ->
                val e = assertFailsWith<IllegalStateException> { c.webTransport("https://127.0.0.1:9/wt") }
                assertEquals("no network", e.message)
            }
            // HTTP/3 switched off is the answer first: the network is not read for a session that cannot run
            testClient(Http3Discovery.H3Only, engine = {
                network { networkId = { error("no network") } }
                http3 { allowed = { false } }
            }).use { c ->
                val e = assertFailsWith<UnsupportedOperationException> { c.webTransport("https://127.0.0.1:9/wt") }
                assertTrue("http3 { allowed }" in e.message.orEmpty(), "$e")
            }
        }

    /**
     * An [AltSvcStore] that throws while the network is recorded fails no WebTransport session: the session reads no
     * Alt-Svc, so it goes on (RFC 7838 section 2.2 keeps only Alt-Svc from such a store). Before, it failed.
     */
    @Test fun negative_aStoreThatIsBehindFailsNoSession() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing { webTransport("/wt") { session -> session.closed.await() } }
                }
            try {
                val inner = InMemoryAltSvcStore()
                val store =
                    object : AltSvcStore by inner {
                        override var networkId: String?
                            get() = inner.networkId
                            set(_) = error("store unavailable")
                    }
                testClient(Http3Discovery.Auto, engine = {
                    network { networkId = { "wifi" } }
                    http3 { altSvcStore = store }
                }).use { client ->
                    val session = client.webTransport("https://127.0.0.1:$port/wt")
                    session.close(0, "done")
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    private class OtherEngine : HttpClientEngineBase("other") {
        override val config: HttpClientEngineConfig = HttpClientEngineConfig()

        override suspend fun execute(data: HttpRequestData): HttpResponseData = error("not used")
    }

    private fun KuicksilverEngine.sessions() = h3.webTransportSessions

    @Test fun echoAgainstKuicksilverServer() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing {
                        webTransport("/wt") { session ->
                            val st = session.acceptBidi()
                            st.input.copyTo(st.output)
                            st.output.flushAndClose()
                            session.sendDatagram(session.receiveDatagram())
                            session.closed.await()
                        }
                    }
                }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val session = client.webTransport("https://127.0.0.1:$port/wt")
                    val st = session.openBidi()
                    st.output.writeFully("ping".encodeToByteArray())
                    st.output.flushAndClose()
                    assertEquals("ping", withTimeout(10.seconds) { st.input.readBuffer().readString() })
                    session.trySendDatagram(byteArrayOf(4, 2))
                    assertContentEquals(byteArrayOf(4, 2), withTimeout(10.seconds) { session.receiveDatagram() })
                    session.close(0, "done")
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * A session uses the pooled connection of its origin and keeps it in use; closing the session returns it to normal
     * idle handling (it stays pooled), after the session's close reached the server.
     */
    @Test fun closingTheSessionReturnsTheConnectionToThePool() =
        h3Test {
            val seen = CompletableDeferred<WebTransportCloseInfo>()
            val (server, port) =
                testServer(configure = {
                    http3 { webTransport { enabled = true } }
                }) { routing { webTransport("/wt") { seen.complete(it.closed.await()) } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val session = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals(1, engine.sessions().value)
                    assertEquals(1, engine.h3.connectionsForProbe()) // the pooled one
                    session.close(7, "bye")
                    withTimeout(10.seconds) { engine.sessions().first { it == 0 } }
                    assertEquals(1, engine.h3.connectionsForProbe(), "still pooled, idle")
                    val info = withTimeout(10.seconds) { seen.await() }
                    assertEquals(7L to "bye", info.code to info.reason)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** RFC 9114 section 3.3: two sessions to one origin share one connection (both sides declare flow control). */
    @Test fun twoSessionsOfOneOriginShareOneConnection() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { echo(it) } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val a = client.webTransport("https://127.0.0.1:$port/wt")
                    val b = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals(1, engine.h3.connectionsForProbe(), "one connection")
                    assertEquals("a", roundTrip(a, "a"))
                    assertEquals("b", roundTrip(b, "b"))
                    // one session ends; the other keeps working on the same connection
                    a.close(0, "")
                    withTimeout(10.seconds) { a.closed.await() }
                    assertEquals("b again", roundTrip(b, "b again"))
                    assertEquals(1, engine.h3.connectionsForProbe())
                    b.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** Requests to the origin go over the same connection as its sessions (it replaced the request-only one). */
    @Test fun requestsShareTheSessionsConnection() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing {
                        webTransport("/wt") { it.closed.await() }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                    val session = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                    // the request-only connection was idle: it closed at once; one connection carries both
                    withTimeout(10.seconds) { while (engine.h3.connectionsForProbe() != 1) kotlinx.coroutines.yield() }
                    assertEquals(1, engine.h3.connectionsForTest().size)
                    session.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * Section 5.2: a server at its session limit refuses one more with H3_REQUEST_REJECTED; the session opens on a second
     * connection, and both keep working.
     */
    @Test fun serverLimitReachedOpensASecondConnection() =
        h3Test {
            val (server, port) =
                testServer(configure = {
                    http3 {
                        webTransport {
                            enabled = true
                            maxSessionsPerConnection = 1
                        }
                    }
                }) { routing { webTransport("/wt") { echo(it) } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val a = client.webTransport("https://127.0.0.1:$port/wt")
                    val b = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals(2, engine.h3.connectionsForProbe(), "a second connection for the second session")
                    assertEquals("a", roundTrip(a, "a"))
                    assertEquals("b", roundTrip(b, "b"))
                    // a third shares the second connection? No: it is full too (limit 1), so a third one
                    val c = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals("c", roundTrip(c, "c"))
                    // the extra connection closes with its session
                    b.close()
                    withTimeout(10.seconds) { while (engine.h3.connectionsForProbe() != 2) kotlinx.coroutines.yield() }
                    a.close()
                    c.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * An extra connection closes with its last session. While its close goes on (its GOAWAY waits for an acknowledgment) no
     * session joins it: the next one opens on a connection of its own, and the closes leave it alone.
     */
    @Test fun negative_noSessionJoinsAnExtraConnectionThatIsBeingClosed() =
        h3Test {
            val (server, port) = testServer(configure = oneSessionServer) { routing { webTransport("/wt") { echo(it) } } }
            val go = CompletableDeferred<Unit>()
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val pool = (client.engine as KuicksilverEngine).h3
                    val sessions = List(4) { client.webTransport("https://127.0.0.1:$port/wt") }
                    assertEquals(4, pool.connectionsForProbe(), "one session a connection")
                    pool.closingForTest = { go.await() }
                    val released = pool.releasesForTest.value
                    for (s in sessions.drop(1)) s.close()
                    withTimeout(10.seconds) { pool.releasesForTest.first { it == released + 3 } }
                    var tried = 0
                    pool.webTransportStepForTest = { if (it == "connection") tried++ }
                    val next = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals(1, tried, "a connection of its own at once")
                    assertEquals(5, pool.connectionsForProbe())
                    go.complete(Unit)
                    withTimeout(10.seconds) { while (pool.connectionsForProbe() != 2) kotlinx.coroutines.yield() }
                    assertEquals("next", roundTrip(next, "next"))
                    assertEquals("first", roundTrip(sessions[0], "first"))
                }
            } finally {
                go.complete(Unit)
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * Sessions racing past a full connection share one new connection rather than opening one each (RFC 9114 section 3.3:
     * "Clients SHOULD NOT open more than one HTTP/3 connection to a given IP address and UDP port"): ten at once with four
     * a connection take three connections, every session works, and the extra ones close with their last session.
     */
    @Test fun negative_racingSessionsShareTheExtraConnections() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { echo(it) } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val sessions =
                        coroutineScope { List(10) { async { client.webTransport("https://127.0.0.1:$port/wt") } }.map { it.await() } }
                    assertEquals(3, engine.h3.connectionsForProbe(), "four sessions a connection")
                    sessions.forEachIndexed { i, s -> assertEquals("s$i", roundTrip(s, "s$i")) }
                    for (s in sessions) s.close()
                    withTimeout(20.seconds) { while (engine.h3.connectionsForProbe() > 1) kotlinx.coroutines.yield() }
                    assertEquals(0, engine.sessions().value)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    private val oneSessionServer: io.kuicksilver.ktor.server.KuicksilverApplicationEngine.Configuration.() -> Unit = {
        http3 {
            webTransport {
                enabled = true
                maxSessionsPerConnection = 1
            }
        }
    }

    /**
     * Sessions waiting for an extra connection another one is setting up share its failure: they all fail as its connect
     * timeout fires, not one after the other with a timeout each. The clock stands still from then on, so a session that
     * went on to a setup of its own would never end.
     */
    @Test fun negative_sessionsWaitingForAFailedSetupFailWithinOneTimeout() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        steppedTest {
            val (server, port) = testServer(configure = oneSessionServer) { routing { webTransport("/wt") { echo(it) } } }
            try {
                testClient(Http3Discovery.Auto, engine = {
                    seamsForTest = seams
                    connectTimeout = 4.seconds
                }).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val a = client.webTransport("https://127.0.0.1:$port/wt")
                    val setups = MutableStateFlow(0)
                    val waiters = engine.h3.extraWaitersForTest.value
                    engine.h3.extraConnectForTest = {
                        setups.update { it + 1 }
                        awaitCancellation() // the server takes no new connection
                    }
                    val sessions = List(6) { async(seams.dispatcher) { runCatching { client.webTransport("https://127.0.0.1:$port/wt") } } }
                    // a connection may take four of this client's sessions: two setups, the other four sessions wait for them
                    combine(setups, engine.h3.extraWaitersForTest) { opened, joined -> opened to joined - waiters }.first { it == 2 to 4 }
                    clock.awaitTimer(4.seconds, 6)
                    clock.advanceOverSeveral(4.seconds)
                    val outcomes = withTimeout(10.seconds) { sessions.awaitAll() }
                    assertTrue(outcomes.all { it.exceptionOrNull()?.isSetupTimeout() == true }, "$outcomes")
                    assertEquals(2, setups.value, "a session that waited set up a connection of its own")
                    a.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }
    }

    /**
     * A connection that ends just as a session joins it (its last user had left, and it closed) is passed over: the
     * session opens on another one instead of failing.
     */
    @Test fun negative_aConnectionClosingAsASessionJoinsIsPassedOver() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { echo(it) } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    var first = true
                    engine.h3.webTransportStepForTest = { step ->
                        if (step == "connection" && first) {
                            first = false
                            for (c in engine.h3.connectionsForTest()) c.close()
                        }
                    }
                    val s = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals("ok", roundTrip(s, "ok"))
                    s.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /**
     * Two connections in a row that end before the session's CONNECT goes out (RequestNotProcessed.neverSent, or before
     * the server's SETTINGS came, whichever the timing gives) are passed over: the session opens on the third (rv-plat13
     * MAJOR-3, the side of a CONNECT that was never sent).
     */
    @Test fun negative_twoConnectionsEndedBeforeTheConnectAreBothPassedOver() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { echo(it) } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    var ended = 0
                    engine.h3.webTransportStepForTest = { step ->
                        if (step == "connection" && ended < 2) {
                            ended++
                            for (c in engine.h3.connectionsForTest()) c.close()
                        }
                    }
                    val s = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals("ok", roundTrip(s, "ok"))
                    assertEquals(2, ended)
                    s.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** A WebTransport server of its own: every connection kept in [conns], every CONNECT accepted and held open. */
    private suspend fun wtServer(
        conns: kotlinx.coroutines.flow.MutableStateFlow<List<io.kuicksilver.http3.Http3Connection>>,
    ): Pair<Http3Endpoint, kotlinx.coroutines.CoroutineScope> {
        val ep =
            Http3Endpoint.bind(
                InetSocketAddress("127.0.0.1", 0),
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server =
                            QuicServerConfig
                                .Builder(
                                    tlsConfig(TlsRole.Server) {
                                        alpn = listOf(Http3Endpoint.H3)
                                        identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                                    },
                                ).build()
                    }.build(),
                http3Settings {
                    enableConnectProtocol = true
                    webTransport { enabled = true }
                },
            )
        val serving = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Default + kotlinx.coroutines.SupervisorJob())
        serving.launch {
            while (true) {
                val c = acceptUnlessCancelled { ep.accept() }
                conns.value += c
                launch {
                    runCatching {
                        while (true) {
                            val r = c.acceptRequest()
                            launch { runCatching { r.acceptWebTransport().closed.await() } }
                        }
                    }
                }
            }
        }
        return ep to serving
    }

    /**
     * The refusals bound at its limits (rv-plat14 MINOR-4, n-6): a connection whose server sent GOAWAY before the
     * session's CONNECT went out refuses it unsent (RequestNotProcessed.neverSent), and counts as a refusal. Two such
     * connections are passed over and the third carries the session; a third refusal is the session's failure, with no
     * fourth connection.
     */
    @Test fun negative_twoRefusalsArePassedOverAndAThirdIsTheFailure() =
        h3Test {
            for (refused in listOf(2, 3)) {
                val conns = kotlinx.coroutines.flow.MutableStateFlow(emptyList<io.kuicksilver.http3.Http3Connection>())
                val (ep, serving) = wtServer(conns)
                try {
                    testClient(Http3Discovery.H3Only).use { client ->
                        val engine = client.engine as KuicksilverEngine
                        var made: io.kuicksilver.http3.Http3Connection? = null
                        engine.h3.attemptConnectedForTest = { made = it }
                        var goAways = 0
                        engine.h3.webTransportStepForTest = { step ->
                            if (step == "connection" && goAways < refused) {
                                goAways++
                                // the server's GOAWAY on the connection the session got, seen by the client before its CONNECT
                                val ours = withTimeout(10.seconds) { conns.first { it.size == goAways } }.last()
                                ours.goAway()
                                val c = checkNotNull(made)
                                withTimeout(10.seconds) {
                                    while (c.goAwayReceived.value == null &&
                                        !c.closed.isCompleted
                                    ) {
                                        kotlinx.coroutines.yield()
                                    }
                                }
                            }
                        }
                        val r = runCatching { client.webTransport("https://127.0.0.1:${ep.localAddress.port}/wt") }
                        r.getOrNull()?.close(0, "")
                        if (refused == 2) {
                            assertTrue(r.isSuccess, "two refusals passed over: $r")
                        } else {
                            assertIs<Http3Exception.RequestNotProcessed>(r.exceptionOrNull(), "a third refusal is the failure: $r")
                        }
                        assertEquals(3, conns.value.size, "connections for $refused refusals")
                    }
                } finally {
                    serving.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                    ep.close()
                }
            }
        }

    /**
     * The ended-connections bound at its limits (rv-plat14 MINOR-4): a server that never sends its SETTINGS ends each
     * connection once the session's CONNECT is due on it and waits for them, before it went out. Two such
     * connections are passed over; the third is the session's failure, with no fourth connection.
     */
    @Test fun negative_aThirdConnectionEndedBeforeTheServersSettingsIsTheFailure() =
        h3Test {
            val ep =
                QuicEndpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf(Http3Endpoint.H3)
                                            identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                                        },
                                    ).build()
                        }.build(),
                )
            val accepted = kotlinx.coroutines.flow.MutableStateFlow(0)
            val due = Channel<Unit>(Channel.UNLIMITED) // a CONNECT each
            val serving = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Default + kotlinx.coroutines.SupervisorJob())
            serving.launch {
                while (true) {
                    val c = acceptUnlessCancelled { ep.accept() }
                    accepted.value++
                    // no control stream, so no SETTINGS: the CONNECT waits, and the connection ends under it
                    launch {
                        due.receive()
                        runCatching { c.close(0x100, "") }
                    }
                }
            }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    var connects = 0
                    val r =
                        coroutineScope {
                            (client.engine as KuicksilverEngine).h3.webTransportStepForTest = { step ->
                                if (step == "connection") {
                                    connects++
                                    launch { due.send(Unit) } // once this thread is free: the CONNECT waits
                                }
                            }
                            runCatching { client.webTransport("https://127.0.0.1:${ep.localAddress.port}/wt") }
                        }
                    r.getOrNull()?.close(0, "")
                    assertTrue(r.isFailure, "three ended connections: $r")
                    assertEquals(3, connects, "the session's CONNECT was due on each")
                    assertEquals(3, accepted.value, "two passed over, the third the failure: ${r.exceptionOrNull()}")
                }
            } finally {
                serving.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                ep.close()
            }
        }

    /**
     * A refusal on a connection that carries none of our sessions is no session limit (a server's rate, section 5.2):
     * the caller gets it, and no further connection is opened to get round it.
     */
    @Test fun negative_aRefusalWithoutOurSessionsOpensNoFurtherConnection() =
        h3Test {
            val ep =
                Http3Endpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf(Http3Endpoint.H3)
                                            identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                                        },
                                    ).build()
                        }.build(),
                    http3Settings {
                        enableConnectProtocol = true
                        webTransport { enabled = true }
                    },
                )
            val accepted = kotlinx.coroutines.flow.MutableStateFlow(0)
            val serving = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Default + kotlinx.coroutines.SupervisorJob())
            serving.launch {
                while (true) {
                    val c = acceptUnlessCancelled { ep.accept() }
                    accepted.value++
                    launch {
                        while (true) {
                            // every CONNECT refused unprocessed, as a server over its session rate does
                            c.acceptRequest().reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_REJECTED)
                        }
                    }
                }
            }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    assertFailsWith<Http3Exception.RequestNotProcessed> {
                        client.webTransport("https://127.0.0.1:${ep.localAddress.port}/wt")
                    }
                    assertEquals(1, accepted.value, "one connection")
                }
            } finally {
                serving.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                ep.close()
            }
        }

    /**
     * rv-plat13 MAJOR-3: a server that takes the CONNECT and then ends the connection (H3_INTERNAL_ERROR) may have acted
     * on the session. CONNECT is not idempotent (RFC 9110 section 9.2.2): it is not sent again on another connection,
     * and the session fails.
     */
    @Test fun negative_aConnectThatMayHaveGoneOutIsNotSentAgain() =
        h3Test {
            val ep =
                Http3Endpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf(Http3Endpoint.H3)
                                            identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                                        },
                                    ).build()
                        }.build(),
                    http3Settings {
                        enableConnectProtocol = true
                        webTransport { enabled = true }
                    },
                )
            val connects = kotlinx.coroutines.flow.MutableStateFlow(0)
            val serving = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Default + kotlinx.coroutines.SupervisorJob())
            serving.launch {
                while (true) {
                    val c = acceptUnlessCancelled { ep.accept() }
                    launch {
                        runCatching {
                            c.acceptRequest()
                            connects.value++
                            c.close(io.kuicksilver.http3.Http3ErrorCode.INTERNAL_ERROR, "crash")
                        }
                    }
                }
            }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    assertTrue(runCatching { client.webTransport("https://127.0.0.1:${ep.localAddress.port}/wt") }.isFailure)
                    assertEquals(1, connects.value, "the CONNECT went out once")
                }
            } finally {
                serving.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                ep.close()
            }
        }

    /** Section 5.1: without flow control on the server a connection carries one session; the second gets its own. */
    @Test fun negative_withoutFlowControlEachSessionGetsAConnection() =
        h3Test {
            val (server, port) =
                testServer(configure = {
                    http3 {
                        webTransport {
                            enabled = true
                            initialMaxStreamsBidi = 0
                            initialMaxStreamsUni = 0
                            initialMaxData = 0
                        }
                    }
                }) { routing { webTransport("/wt") { echo(it) } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val a = client.webTransport("https://127.0.0.1:$port/wt")
                    val b = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals(2, engine.h3.connectionsForProbe())
                    assertEquals("a", roundTrip(a, "a"))
                    assertEquals("b", roundTrip(b, "b"))
                    a.close()
                    b.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** The connection's loss ends every session on it, with the connection's reason. */
    @Test fun connectionLossEndsEverySession() =
        h3Test {
            val (server, port) =
                testServer(configure = {
                    http3 { webTransport { enabled = true } }
                }) { routing { webTransport("/wt") { it.closed.await() } } }
            testClient(Http3Discovery.Auto).use { client ->
                val engine = client.engine as KuicksilverEngine
                val a = client.webTransport("https://127.0.0.1:$port/wt")
                val b = client.webTransport("https://127.0.0.1:$port/wt")
                engine.h3
                    .connectionsForTest()
                    .single()
                    .quic
                    .close(0x100, "gone")
                val ia = withTimeout(10.seconds) { a.closed.await() }
                val ib = withTimeout(10.seconds) { b.closed.await() }
                assertTrue(ia.cause != null && ib.cause != null, "$ia / $ib")
                assertFailsWith<io.kuicksilver.http3.WebTransportException.SessionClosed> { a.openBidi() }
                withTimeout(10.seconds) { engine.sessions().first { it == 0 } }
            }
            server.stopSuspend(100, 1000)
        }

    /** The server ending the session ends it on the client too, and frees its place. */
    @Test fun serverCloseEndsTheSession() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { } } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val session = client.webTransport("https://127.0.0.1:$port/wt")
                    assertEquals(0L, withTimeout(10.seconds) { session.closed.await() }.code)
                    withTimeout(10.seconds) { engine.sessions().first { it == 0 } }
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun serverWithoutWtFailsWithSettings() =
        h3Test {
            val (server, port) = testServer { routing { } }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    assertFailsWith<Http3Exception.Settings> { client.webTransport("https://127.0.0.1:$port/wt") }
                    withTimeout(10.seconds) { engine.sessions().first { it == 0 } } // no session stays counted
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun negative_nonKuicksilverEngineFails() =
        clientTest {
            HttpClient(OtherEngine()).use { client ->
                assertFailsWith<IllegalStateException> { client.webTransport("https://example.com/wt") }
            }
        }

    @Test fun negative_plainHttpRefused() =
        clientTest {
            testClient(Http3Discovery.Auto).use { client ->
                assertFailsWith<IllegalArgumentException> { client.webTransport("http://127.0.0.1:1/wt") }
            }
        }

    /** After HttpClient.close() no endpoint is bound again: the call fails and leaves nothing behind. */
    @Test fun negative_afterCloseFails() =
        clientTest {
            val client = testClient(Http3Discovery.Auto)
            val engine = client.engine as KuicksilverEngine
            client.close() // refuses at once, before the engine's asynchronous cleanup
            val e = assertFailsWith<IllegalStateException> { client.webTransport("https://127.0.0.1:1/wt") }
            assertEquals("the client is closed", e.message)
            assertFalse(engine.h3.endpointBoundForTest)
            assertEquals(0, engine.sessions().value)
        }

    /** WebTransport runs over UDP: a proxy that applies to the URL refuses it, with how to get around that. */
    @Test fun negative_proxyRefused() =
        clientTest {
            testClient(Http3Discovery.Auto, engine = { proxy = ProxyBuilder.http("http://127.0.0.1:9") }).use { client ->
                val e = assertFailsWith<UnsupportedOperationException> { client.webTransport("https://127.0.0.1:1/wt") }
                assertTrue("proxyPolicy = WebTransportProxyPolicy.BypassHttpProxy" in e.message.orEmpty(), e.message)
                assertEquals(0, (client.engine as KuicksilverEngine).sessions().value)
            }
        }

    @Test fun proxyIgnoredWhenAsked() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { } } }
            try {
                testClient(Http3Discovery.Auto, engine = {
                    proxy = ProxyBuilder.http("http://127.0.0.1:9")
                    http3 { webTransport { proxyPolicy = WebTransportProxyPolicy.BypassHttpProxy } }
                }).use { client ->
                    assertEquals(0L, withTimeout(10.seconds) { client.webTransport("https://127.0.0.1:$port/wt").closed.await() }.code)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun negative_h1OnlyRefused() =
        clientTest {
            testClient(null).use { client ->
                assertFailsWith<UnsupportedOperationException> { client.webTransport("https://127.0.0.1:1/wt") }
            }
        }

    /** At most `http3 { webTransport { maxSessions } }` at once; one more fails at once instead of waiting. */
    @Test fun negative_sessionCapExceeded() =
        h3Test {
            val (server, port) =
                testServer(configure = {
                    http3 { webTransport { enabled = true } }
                }) { routing { webTransport("/wt") { it.closed.await() } } }
            try {
                testClient(Http3Discovery.Auto, engine = { http3 { webTransport { maxSessions = 1 } } }).use { client ->
                    val first = client.webTransport("https://127.0.0.1:$port/wt")
                    val e = assertFailsWith<IllegalStateException> { client.webTransport("https://127.0.0.1:$port/wt") }
                    assertTrue("http3 { webTransport { maxSessions } }" in e.message.orEmpty(), e.message)
                    assertEquals(1, (client.engine as KuicksilverEngine).sessions().value)
                    first.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    /** A call cancelled while the server has not answered the CONNECT frees its place, and its connection falls idle. */
    @Test fun cancellationDuringConnectReleasesTheConnection() =
        h3Test {
            val ep =
                Http3Endpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf("h3")
                                            identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                                        },
                                    ).build()
                        }.build(),
                    http3Settings {
                        enableConnectProtocol = true
                        webTransport { enabled = true }
                    },
                )
            try {
                coroutineScope {
                    val got = CompletableDeferred<Unit>()
                    launch {
                        val conn = ep.accept()
                        conn.acceptRequest() // and never answered
                        got.complete(Unit)
                    }
                    testClient(Http3Discovery.Auto).use { client ->
                        val engine = client.engine as KuicksilverEngine
                        val call = async { client.webTransport("https://127.0.0.1:${ep.localAddress.port}/wt") }
                        withTimeout(10.seconds) { got.await() }
                        assertEquals(listOf(true to 1), engine.h3.activeForTest(), "the call uses the connection")
                        call.cancel()
                        withTimeout(10.seconds) { engine.sessions().first { it == 0 } }
                        withTimeoutOrNull(10.seconds) { engine.h3.releasesForTest.first { engine.h3.activeForTest() == listOf(true to 0) } }
                            ?: fail("the connection is still in use: ${engine.h3.activeForTest()}")
                    }
                }
            } finally {
                ep.close()
            }
        }

    /** An address whose handshake fails gives way to the next resolved one within the connect timeout. */
    @Test fun nextAddressAfterAFailedHandshake() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { } } }
            val wrong =
                QuicEndpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf("not-h3") // refuses our handshake at once
                                            identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                                        },
                                    ).build()
                        }.build(),
                )
            try {
                testClient(Http3Discovery.Auto, engine = {
                    resolverForTest = { _, p ->
                        listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), wrong.localAddress.port), TcpAddress(byteArrayOf(127, 0, 0, 1), p))
                    }
                }).use { client ->
                    assertEquals(0L, withTimeout(10.seconds) { client.webTransport("https://server.test:$port/wt").closed.await() }.code)
                }
            } finally {
                wrong.close()
                server.stopSuspend(100, 1000)
            }
        }

    /** A WebTransport session's origin is resolved by the application resolver (`dns`), as a request's is. */
    @Test fun theApplicationDnsResolvesAWebTransportOrigin() =
        h3Test {
            val (server, port) =
                testServer(
                    configure = { http3 { webTransport { enabled = true } } },
                ) { routing { webTransport("/wt") { } } }
            val asked = kotlinx.coroutines.sync.Mutex() to ArrayList<String>()
            try {
                testClient(Http3Discovery.Auto, engine = {
                    network {
                        dns =
                            Dns { host ->
                                asked.first.withLock { asked.second += host }
                                listOf(IpAddress.parse("127.0.0.1"))
                            }
                    }
                }).use { client ->
                    assertEquals(0L, withTimeout(10.seconds) { client.webTransport("https://server.test:$port/wt").closed.await() }.code)
                }
                assertEquals(listOf("server.test"), asked.first.withLock { asked.second.toList() })
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    private suspend fun echo(session: io.kuicksilver.http3.WebTransportSession) {
        while (true) {
            val st = runCatching { session.acceptBidi() }.getOrNull() ?: return
            st.input.copyTo(st.output)
            st.output.flushAndClose()
        }
    }

    private suspend fun roundTrip(
        session: io.kuicksilver.http3.WebTransportSession,
        text: String,
    ): String {
        val st = session.openBidi()
        st.output.writeFully(text.encodeToByteArray())
        st.output.flushAndClose()
        return withTimeout(10.seconds) { st.input.readBuffer().readString() }
    }
}
