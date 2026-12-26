// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.install
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.VerifyReason
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import io.ktor.server.websocket.WebSockets as ServerWebSockets
import io.ktor.server.websocket.webSocket as serverWebSocket

/** Happy Eyeballs (RFC 8305) through the engine: the per-family resolution and the address race of TCP and QUIC. */
class ClientHappyEyeballsTest {
    private val loopback6 = TcpAddress(ByteArray(16).also { it[15] = 1 }, 0)
    private val loopback4 = TcpAddress(byteArrayOf(127, 0, 0, 1), 0)

    /**
     * HTTP/3 races the addresses as TCP does: the first address (IPv6 first, RFC 6724) never answers QUIC, the second one
     * starts one connection attempt delay later and wins. Before, HTTP/3 connected to the first address only, and with
     * `H3Only` (no TCP to fall back to) the request failed at the connect timeout.
     */
    @Test fun h3RacesTheAddressesOfAName() =
        h3Test {
            // the first address swallows QUIC where the host has IPv6 loopback (on the server's port, a fresh pair when it is
            // taken on ::1); elsewhere a connect to it fails at once. A DatagramIo binds ::1 itself: ktor-network on Native
            // binds ::1 as the wildcard :: (KTOR-10017)
            val ipv6 = ipv6LoopbackAvailable()
            if (!ipv6) println("h3RacesTheAddressesOfAName: no IPv6 loopback ([::1]:0 does not bind), the first address fails at once")
            val serve: io.ktor.server.application.Application.() -> Unit = {
                routing { get("/") { call.respondText("v=${call.request.local.version}") } }
            }
            val (server, silent, port) =
                if (ipv6) {
                    bindOnSamePort(
                        { p -> testServer(port = p, module = serve).let { (s, bound) -> s to bound } },
                        { it.stop(100, 500) },
                        { p -> DatagramIo.open(InetSocketAddress("::1", p)).let { it to it.localAddress.port } },
                        { it.close() },
                    ).let { (s, d, p) -> Triple(s, d as DatagramIo?, p) }
                } else {
                    testServer(module = serve).let { (s, p) -> Triple(s, null as DatagramIo?, p) }
                }
            val tried = ArrayList<String>()
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    connectTimeout = 20.seconds
                    familyResolverForTest = { _, v6 -> listOf(if (v6) loopback6 else loopback4) }
                }).use { c ->
                    (c.engine as KuicksilverEngine).h3.endpointChosenForTest = { remote, _ -> tried += remote.ipLiteral() }
                    val start = TimeSource.Monotonic.markNow()
                    val r = c.get("https://server.test:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                    assertEquals("v=HTTP/3", r.bodyAsText())
                    assertTrue(start.elapsedNow() < 10.seconds, "${start.elapsedNow()}")
                }
                // with the silent socket the race ran: the first attempt went to ::1 and the second to 127.0.0.1
                if (silent != null) assertEquals(listOf("::1", "127.0.0.1"), tried)
            } finally {
                silent?.close()
                server.stop(100, 500)
            }
        }

    /**
     * The first address has no route: the QUIC packets sent there are lost without a word, and the next address does not wait
     * for that attempt (RFC 8305 section 5), here with no attempt delay at all that would start it. With 0-RTT, which keeps
     * what it learned of the addresses, and without.
     */
    @Test fun negative_quicDoesNotWaitForAnAddressWithoutARoute() =
        h3Test {
            val nowhere = TcpAddress(ByteArray(16).also { "20010db8".hexToByteArray().copyInto(it) }, 0) // RFC 3849's prefix
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                for (early in listOf(false, true)) {
                    val attempted = CompletableDeferred<Unit>()
                    testClient(Http3Discovery.H3Only, engine = {
                        connectTimeout = 300.seconds
                        network { happyEyeballsDelay = null }
                        http3 { earlyData { enabled = early } }
                        sourceForTest = { if (it.isIpv6) null else it }
                        familyResolverForTest = { _, v6 ->
                            if (!v6) attempted.await() // the A answer comes when the attempt to the other address is under way
                            listOf(if (v6) nowhere else loopback4)
                        }
                    }).use { c ->
                        (c.engine as KuicksilverEngine).h3.endpointChosenForTest =
                            { remote, _ -> if (':' in remote.ipLiteral()) attempted.complete(Unit) }
                        val r = kotlinx.coroutines.withTimeout(30.seconds) { c.get("https://server.test:$port/") }
                        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                    }
                    assertTrue(attempted.isCompleted, "the address was tried")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The server at the reachable address answers with an expired certificate, the other address has no route: the request
     * fails with what the server answered, not at the connect timeout, over HTTP/3 alone, in the h3/h1 race, and when TCP
     * waits for HTTP/3 to fail.
     */
    @Test fun negative_anAddressWithoutARouteDoesNotHideTheFailure() =
        h3Test {
            val expired = TlsIdentity.fromDer(listOf(TestCerts.expired), TestCerts.expiredKey.copyOf())
            val serve: io.ktor.server.application.Application.() -> Unit = { routing { get("/") { call.respondText("ok") } } }

            suspend fun bind(p: Int) =
                testServer(port = p, tls = { tls { identity = expired } }, module = serve).let { (s, bound) ->
                    s to
                        bound
                }
            // ::1 stands for the address without a route: whatever is sent there is swallowed
            val (server, silent, port) =
                if (ipv6LoopbackAvailable()) {
                    bindOnSamePort(
                        { p -> bind(p) },
                        { it.stop(100, 500) },
                        { p -> DatagramIo.open(InetSocketAddress("::1", p)).let { it to it.localAddress.port } },
                        { it.close() },
                    ).let { (s, d, p) -> Triple(s, d as DatagramIo?, p) }
                } else {
                    bind(0).let { (s, p) -> Triple(s, null as DatagramIo?, p) }
                }
            try {
                for ((discovery, start) in listOf(
                    Http3Discovery.H3Only to RaceHeadStart.Adaptive,
                    Http3Discovery.Preferred to RaceHeadStart.Adaptive,
                    Http3Discovery.Preferred to RaceHeadStart.NoRace,
                )) {
                    testClient(discovery, engine = {
                        connectTimeout = 300.seconds
                        http3 { expert { raceHeadStart = start } }
                        sourceForTest = { if (it.isIpv6) null else it }
                        familyResolverForTest = { _, v6 -> listOf(if (v6) loopback6 else loopback4) }
                    }).use { c ->
                        val e =
                            kotlinx.coroutines.withTimeout(30.seconds) {
                                runCatching { c.get("https://server.test:$port/") }.exceptionOrNull()
                            }
                        assertIs<VerifyReason.Expired>(certificateFailure(e)?.reason, "$discovery, $start: $e")
                    }
                }
            } finally {
                silent?.close()
                server.stop(100, 500)
            }
        }

    /**
     * The one address with a route refuses, the other one is silent. A source found for it by the end of the 250 ms keeps its
     * attempt running, here to the connect timeout; without one the call ends with the refusal. The source is asked of the
     * system anew then, not of what the race's sort remembers.
     */
    @Test fun aSourceThatComesUpKeepsTheAttemptRunning() =
        h3Test {
            if (!ipv6LoopbackAvailable()) return@h3Test println("aSourceThatComesUpKeepsTheAttemptRunning: no IPv6 loopback, skipped")
            val refuse = ConnectionAdmission { AdmissionDecision.Close(TransportError.CONNECTION_REFUSED) }
            val (refuses, silent, port) =
                bindOnSamePort(
                    { p -> quicServer("h3", refuse, port = p).let { it to it.localAddress.port } },
                    { it.close() },
                    { p -> DatagramIo.open(InetSocketAddress("::1", p)).let { it to it.localAddress.port } },
                    { it.close() },
                )
            try {
                // the origin's addresses, and a CONNECT-UDP proxy's
                for ((comesUp, proxied) in listOf(true to false, false to false, false to true)) {
                    val refused = MutableStateFlow(false)
                    val failures = MutableStateFlow(emptyList<ConnectFailure>())
                    testClient(Http3Discovery.H3Only, engine = {
                        connectTimeout = if (comesUp) 3.seconds else 60.seconds
                        observability {
                            eventListener =
                                object : KuicksilverEventListener() {
                                    override fun connectFailed(
                                        request: io.ktor.client.request.HttpRequestData,
                                        failure: ConnectFailure,
                                    ) {
                                        refused.value = true
                                        failures.update { it + failure }
                                    }
                                }
                        }
                        if (proxied) {
                            proxies {
                                connectUdp =
                                    ConnectUdpProxy(UdpProxyTemplate.wellKnown("server.test:$port")) { it.host == "origin.test" }
                            }
                        }
                        sourceForTest = { if (it.isIpv6 && !(comesUp && refused.value)) null else it }
                        familyResolverForTest = { _, v6 -> listOf(if (v6) loopback6 else loopback4) }
                    }).use { c ->
                        val url = if (proxied) "https://origin.test/" else "https://server.test:$port/"
                        val e = runCatching { c.get(url) }.exceptionOrNull()
                        assertEquals(comesUp, e is ConnectTimeoutException, "comesUp=$comesUp: $e")
                        // each attempt is reported once, the silent one with the timeout or as one without a route
                        val (six, four) = failures.value.partition { ':' in it.address!!.ipLiteral() }
                        assertEquals(1, four.size, "${failures.value}")
                        val f = six.single()
                        assertEquals(proxied, f.viaProxy, "$f")
                        assertEquals(ConnectStage.QuicHandshake, f.stage)
                        assertEquals(QuicHandshakeProgress.NoPacketReceived, f.quicProgress)
                        if (comesUp) assertIs<ConnectTimeoutException>(f.cause) else assertTrue("No route" in "${f.cause}", "$f")
                        assertEquals(failures.value.toSet(), e?.kuicksilverDiagnostics?.connectFailures?.toSet())
                    }
                }
            } finally {
                silent.close()
                refuses.close()
            }
        }

    /** The refused certificate in [e] or its causes. */
    private fun certificateFailure(e: Throwable?): TlsException.Verify? =
        generateSequence(e) { it.cause }.take(10).firstNotNullOfOrNull { it as? TlsException.Verify }

    /**
     * The probe finds no source for an address that works: its server's refused certificate is still the call's failure, not
     * the CONNECTION_REFUSED of the other address, which would count as "try again" and mark nothing. Directly, and at a
     * CONNECT-UDP proxy's addresses, where it is the [ProxyTlsException]. The control has a source for both.
     */
    @Test fun negative_anAnswerFromAnAddressWithoutASourceIsTold() =
        h3Test {
            if (!ipv6LoopbackAvailable()) {
                return@h3Test println(
                    "negative_anAnswerFromAnAddressWithoutASourceIsTold: no IPv6 loopback, skipped",
                )
            }
            val expired = TlsIdentity.fromDer(listOf(TestCerts.expired), TestCerts.expiredKey.copyOf())
            val (answers, refuses, port) =
                bindOnSamePort(
                    { p ->
                        testServer(host = "::1", port = p, tls = { tls { identity = expired } }) {
                            routing { get("/") { call.respondText("ok") } }
                        }
                    },
                    { it.stop(100, 500) },
                    { p ->
                        // refuses every client (RFC 9000 section 5.2.2)
                        val refuse = ConnectionAdmission { AdmissionDecision.Close(TransportError.CONNECTION_REFUSED) }
                        quicServer("h3", refuse, port = p).let { it to it.localAddress.port }
                    },
                    { it.close() },
                )
            try {
                for (hasSource in listOf(true, false)) {
                    for (proxied in listOf(false, true)) {
                        testClient(Http3Discovery.H3Only, engine = {
                            connectTimeout = 60.seconds
                            sourceForTest = { if (it.isIpv6 && !hasSource) null else it }
                            familyResolverForTest = { _, v6 -> listOf(if (v6) loopback6 else loopback4) }
                            if (proxied) {
                                proxies {
                                    connectUdp =
                                        ConnectUdpProxy(UdpProxyTemplate.wellKnown("server.test:$port")) { it.host == "origin.test" }
                                }
                            }
                        }).use { c ->
                            val url = if (proxied) "https://origin.test/" else "https://server.test:$port/"
                            val e = runCatching { c.get(url) }.exceptionOrNull()
                            assertIs<VerifyReason.Expired>(certificateFailure(e)?.reason, "source=$hasSource, proxied=$proxied: $e")
                            if (proxied) assertIs<ProxyTlsException>(e, "source=$hasSource")
                        }
                    }
                }
            } finally {
                refuses.close()
                answers.stop(100, 500)
            }
        }

    /**
     * What docs/guide/client.md says: over TCP the first address that accepts the connection is the one, so its refused
     * certificate ends the call (RFC 8305 sections 5 and 9.2); a QUIC handshake includes TLS, so the race goes on.
     */
    @Test fun theFirstTcpConnectionIsTheOneAndQuicGoesOn() =
        h3Test {
            if (!ipv6LoopbackAvailable()) return@h3Test println("theFirstTcpConnectionIsTheOneAndQuicGoesOn: no IPv6 loopback, skipped")
            val expired = TlsIdentity.fromDer(listOf(TestCerts.expired), TestCerts.expiredKey.copyOf())
            val serve: io.ktor.server.application.Application.() -> Unit = { routing { get("/") { call.respondText("ok") } } }
            val (good, bad, port) =
                bindOnSamePort(
                    { p -> testServer(port = p, module = serve).let { (s, bound) -> s to bound } },
                    { it.stop(100, 500) },
                    { p ->
                        testServer(host = "::1", port = p, tls = { tls { identity = expired } }, module = serve)
                            .let { (s, bound) -> s to bound }
                    },
                    { it.stop(100, 500) },
                )
            try {
                for (discovery in listOf(null, Http3Discovery.H3Only)) {
                    testClient(discovery, engine = {
                        connectTimeout = 60.seconds
                        familyResolverForTest = { _, v6 -> listOf(if (v6) loopback6 else loopback4) }
                    }).use { c ->
                        val r = runCatching { c.get("https://server.test:$port/").bodyAsText() }
                        if (discovery == null) {
                            assertTrue(r.isFailure && r.exceptionOrNull() !is ConnectTimeoutException, "$r")
                        } else {
                            assertEquals("ok", r.getOrThrow())
                        }
                    }
                }
            } finally {
                bad.stop(100, 500)
                good.stop(100, 500)
            }
        }

    /**
     * Over TCP too: "network unreachable" of an address without a source never is the call's failure while another address
     * was refused. A refusal is an answer: it counts whatever the probe said, and the last failure is the call's then.
     */
    @Test fun negative_tcpReportsTheFailureOfAnAddressThatWasReached() =
        clientTest {
            for (unreachable in listOf(true, false)) {
                val asked = CompletableDeferred<Unit>()
                val failures = MutableStateFlow(emptyList<ConnectFailure>())
                val events =
                    object : KuicksilverEventListener() {
                        override fun connectFailed(
                            request: io.ktor.client.request.HttpRequestData,
                            failure: ConnectFailure,
                        ) = failures.update { it + failure }
                    }
                testClient(engine = {
                    connectTimeout = 20.seconds
                    observability { eventListener = events }
                    sourceForTest = { if (it.isIpv6) null else it }
                    familyResolverForTest = { _, v6 ->
                        // the A answer first: the sort then puts the address without a source last
                        if (v6) asked.await() else asked.complete(Unit)
                        listOf(if (v6) loopback6 else loopback4)
                    }
                }).use { c ->
                    if (unreachable) {
                        (c.engine as KuicksilverEngine).h1.tcpConnectForTest =
                            { if (it.isIpv6) throw IOException("Network is unreachable") }
                    } else if (!ipv6LoopbackAvailable()) {
                        return@use
                    }
                    val e = runCatching { c.get("http://origin.test:1/") }.exceptionOrNull() // tcpmux: nobody listens
                    val causes = generateSequence(e) { it.cause }.take(10).toList()
                    assertEquals(2, failures.value.size, "${failures.value}")
                    val told = if (unreachable) failures.value.single { ':' !in it.address!!.ipLiteral() } else failures.value.last()
                    val other = failures.value.single { it !== told }
                    assertTrue(causes.any { it === told.cause }, "unreachable=$unreachable: $e")
                    assertTrue(causes.none { it === other.cause }, "unreachable=$unreachable: $e")
                }
            }
        }

    /**
     * RFC 8305 section 3: an A answer does not wait for a AAAA answer that never comes beyond the Resolution Delay, and the
     * IPv4 connection is made while the AAAA query is still out.
     */
    @Test fun negative_aStalledAaaaQueryDoesNotHoldTheConnection() =
        clientTest {
            val (server, port) = testServer(plain = true) { routing { get("/") { call.respondText("ok") } } }
            val never = CompletableDeferred<Unit>()
            val asked = MutableStateFlow(emptySet<Boolean>())
            try {
                testClient(engine = {
                    connectTimeout = 20.seconds
                    familyResolverForTest = { _, v6 ->
                        asked.update { it + v6 }
                        if (v6) never.await()
                        listOf(loopback4)
                    }
                }).use { c ->
                    val start = TimeSource.Monotonic.markNow()
                    assertEquals("ok", c.get("http://origin.test:$port/").bodyAsText())
                    assertTrue(start.elapsedNow() < 10.seconds, "${start.elapsedNow()}")
                }
                assertEquals(setOf(true, false), asked.value)
            } finally {
                never.complete(Unit)
                server.stop(100, 500)
            }
        }

    private suspend fun echoServer() =
        testServer {
            install(ServerWebSockets)
            routing {
                serverWebSocket("/ws") {
                    for (f in incoming) if (f is Frame.Text) send(Frame.Text("echo:" + f.readText()))
                }
            }
        }

    /** A WebSocket's CONNECTING lock (RFC 6455 section 4.1) is keyed by the families that answered: [discovery]'s. */
    private suspend fun webSocketWithAStalledAaaa(discovery: Http3Discovery?) {
        val (server, port) = echoServer()
        val never = CompletableDeferred<Unit>()
        try {
            testClient(discovery, engine = {
                connectTimeout = 20.seconds
                familyResolverForTest = { _, v6 ->
                    if (v6) never.await()
                    listOf(loopback4)
                }
            }, block = { install(WebSockets) }).use { c ->
                val start = TimeSource.Monotonic.markNow()
                c.webSocket("wss://server.test:$port/ws") {
                    send(Frame.Text("hi"))
                    assertEquals("echo:hi", (incoming.receive() as Frame.Text).readText())
                }
                assertTrue(start.elapsedNow() < 10.seconds, "${start.elapsedNow()}")
            }
        } finally {
            never.complete(Unit)
            server.stop(100, 500)
        }
    }

    /** Over HTTP/1.1: the keys came from both families, so a stalled AAAA cost the connect timeout (a failure). */
    @Test fun negative_aWebSocketOverH1DoesNotWaitForAStalledAaaa() = clientTest { webSocketWithAStalledAaaa(null) }

    /** Over HTTP/3: the keys came from both families outside any timeout, so a stalled AAAA held the WebSocket for good. */
    @Test fun negative_aWebSocketOverH3DoesNotWaitForAStalledAaaa() = h3Test { webSocketWithAStalledAaaa(Http3Discovery.H3Only) }

    /**
     * A WebSocket over HTTP/3 keys its CONNECTING lock by the URL's name and the address of the connection it uses, with no
     * lookup: here the name no longer resolves at all once the connection is up, and the WebSocket still goes through.
     * Before, it resolved the name again for its keys and waited for the lookup until the connect timeout.
     */
    @Test fun negative_aWebSocketOverH3TakesTheConnectionsAddressWithoutALookup() =
        h3Test {
            val (server, port) =
                testServer {
                    install(ServerWebSockets)
                    routing {
                        get("/") { call.respondText("up") }
                        serverWebSocket("/ws") {
                            for (f in incoming) if (f is Frame.Text) send(Frame.Text("echo:" + f.readText()))
                        }
                    }
                }
            val stalled = MutableStateFlow(false)
            val never = CompletableDeferred<Unit>()
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    connectTimeout = 20.seconds
                    familyResolverForTest = { _, v6 ->
                        if (stalled.value) never.await()
                        if (v6) emptyList() else listOf(loopback4)
                    }
                }, block = { install(WebSockets) }).use { c ->
                    assertEquals("up", c.get("https://server.test:$port/").bodyAsText())
                    stalled.value = true
                    val start = TimeSource.Monotonic.markNow()
                    c.webSocket("wss://server.test:$port/ws") {
                        send(Frame.Text("hi"))
                        assertEquals("echo:hi", (incoming.receive() as Frame.Text).readText())
                    }
                    assertTrue(start.elapsedNow() < 10.seconds, "${start.elapsedNow()}")
                }
            } finally {
                never.complete(Unit)
                server.stop(100, 500)
            }
        }
}
