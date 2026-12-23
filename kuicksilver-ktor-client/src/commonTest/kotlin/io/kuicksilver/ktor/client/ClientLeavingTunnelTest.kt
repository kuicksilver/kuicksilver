// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.UdpProxy
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A CONNECT-UDP proxy that is going away (RFC 9114 section 5.2: GOAWAY on its connection, then a grace period in which the
 * tunnel still works): the next request opens a tunnel over a new connection to the proxy, and the requests in the old
 * tunnel finish there. The proxy's connections are seen from its side ([RawH3Server]).
 */
class ClientLeavingTunnelTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What the proxy does with a CONNECT-UDP on a connection after the first. */
    private enum class Second { Serve, Refuse, Hold }

    private class World(
        val client: HttpClient,
        val origin: String,
        val proxy: RawH3Server,
        val target: RawH3Server,
        /** Requests to `/held` the target has. */
        val held: MutableStateFlow<Int>,
        val release: CompletableDeferred<Unit>,
        /** CONNECT-UDP requests the proxy holds or refused. */
        val turnedAway: MutableStateFlow<Int>,
        @kotlin.concurrent.Volatile var second: Second,
    ) {
        val pool get() = (client.engine as KuicksilverEngine).h3

        /** The number of the target's connection that served the request: one per tunnel. */
        suspend fun get(path: String = "/"): String = withTimeout(20.seconds) { client.get(origin + path).bodyAsText() }

        /** GOAWAY on the proxy's connection [index], until the client has it. */
        suspend fun leave(
            on: CoroutineScope,
            index: Int = 0,
        ) {
            val inner = pool.connectionsForTest().single()
            proxy.connection(index).goAway(on)
            withTimeout(10.seconds) { while (!pool.tunnelLeavingForTest(inner)) yield() }
        }
    }

    private fun test(
        second: Second = Second.Serve,
        /** The origin has HTTPS records, from a resolver that may be asked although a proxy is used. */
        records: Boolean = false,
        engine: KuicksilverEngineConfig.() -> Unit = {},
        block: suspend CoroutineScope.(World) -> Unit,
    ) = h3Test {
        val udp =
            UdpProxy(
                UdpProxyConfig(
                    targetFilter = UdpTargetFilter.addresses("127.0.0.1"),
                    resolver = { listOf(byteArrayOf(127, 0, 0, 1)) },
                    refuseOwnAddresses = false, // proxy and target share this host's loopback by construction
                    packetTooBig = false,
                    socketFactory = { DatagramIo.open(InetSocketAddress("127.0.0.1", 0)) },
                ),
            )
        val held = MutableStateFlow(0)
        val turnedAway = MutableStateFlow(0)
        val release = CompletableDeferred<Unit>()
        var world: World? = null
        RawH3Server.run(onRequest = { n, r ->
            if (r.path == "/held") {
                held.update { it + 1 }
                release.await()
            }
            r.answer("$n")
        }) { target ->
            RawH3Server.run(
                settings =
                    Http3Settings
                        .Builder()
                        .apply {
                            enableConnectProtocol = true
                            h3Datagram = true
                        }.build(),
                onRequest = { n, r ->
                    when (if (n == 0) Second.Serve else world!!.second) {
                        Second.Serve -> {
                            udp.serve(r)
                        }

                        Second.Refuse -> {
                            turnedAway.update { it + 1 } // before the answer: the client goes on as soon as it has it
                            r.respond(503).finish()
                        }

                        Second.Hold -> {
                            turnedAway.update { it + 1 }
                            awaitCancellation()
                        }
                    }
                },
            ) { proxy ->
                testClient(Http3Discovery.H3Only, engine = {
                    proxies { connectUdp = ConnectUdpProxy(UdpProxyTemplate.wellKnown("127.0.0.1:${proxy.port}")) }
                    if (records) {
                        network {
                            httpsRecords =
                                HttpsRecordsForTest(private = true) { name ->
                                    listOf(SvcbRecord(1, "ep.test", listOf("h3"), true, null, emptyList(), emptyList(), 300, name))
                                }
                        }
                    }
                    engine()
                }).use { c ->
                    val host = if (records) "server.test" else "127.0.0.1"
                    val w = World(c, "https://$host:${target.port}", proxy, target, held, release, turnedAway, second)
                    world = w
                    try {
                        block(w)
                    } finally {
                        release.complete(Unit)
                    }
                }
            }
        }
    }

    @Test fun negative_theNextRequestLeavesATunnelWhoseProxyIsGoing() = theNextRequestLeavesTheTunnel(records = false)

    /** The same for an origin with HTTPS records, whose requests are handed the open connection directly. */
    @Test fun negative_theNextRequestToARecordsEndpointLeavesATunnelWhoseProxyIsGoing() = theNextRequestLeavesTheTunnel(records = true)

    private fun theNextRequestLeavesTheTunnel(records: Boolean) =
        test(records = records) { w ->
            assertEquals("0", w.get())
            val slow = async { w.get("/held") }
            withTimeout(10.seconds) { w.held.first { it == 1 } }
            w.leave(this)
            assertEquals("1", w.get(), "a new tunnel")
            assertEquals("1", w.get(), "which the pool keeps")
            assertEquals(2, w.proxy.accepted.value.size, "over a new connection to the proxy")
            assertFalse(w.target.connection(0).closed, "a request is still on it")
            assertFalse(w.proxy.connection(0).closed)
            w.release.complete(Unit)
            assertEquals("0", slow.await())
            // the last request done, the old connection closes, and its connection to the proxy with it (the target may miss
            // the close: it goes out as a datagram of a tunnel that ends)
            w.proxy.connection(0).ended()
            assertFalse(w.proxy.connection(1).closed)
        }

    /** The proxy takes no new client (it is stopping, with nobody to take over): the old tunnel serves while it lasts. */
    @Test fun negative_aRefusedReplacementLeavesTheTunnelInUse() = aRefusedReplacement(records = false)

    /** The same for an origin with HTTPS records: its endpoint is not given up for it. */
    @Test fun negative_aRefusedReplacementLeavesTheTunnelToARecordsEndpointInUse() = aRefusedReplacement(records = true)

    private fun aRefusedReplacement(records: Boolean) =
        test(Second.Refuse, records) { w ->
            assertEquals("0", w.get())
            w.leave(this)
            assertEquals("0", w.get())
            assertEquals(1, w.turnedAway.value, "a new tunnel was tried first")
            assertEquals("0", w.get())
            assertEquals(1, w.turnedAway.value, "once for this tunnel")
            assertEquals(1, w.pool.connectionsForTest().size)
        }

    /** A replacement that does not come within the connect timeout: as a refused one. */
    @Test fun negative_aReplacementThatTimesOutLeavesTheTunnelInUse() = aReplacementThatTimesOut(records = false)

    @Test fun negative_aReplacementThatTimesOutLeavesTheTunnelToARecordsEndpointInUse() = aReplacementThatTimesOut(records = true)

    private fun aReplacementThatTimesOut(records: Boolean) =
        test(Second.Hold, records, engine = { connectTimeout = 1.seconds }) { w ->
            assertEquals("0", w.get())
            w.leave(this)
            assertEquals("0", w.get())
            assertEquals(1, w.turnedAway.value)
            assertEquals("0", w.get())
            assertEquals(1, w.turnedAway.value)
        }

    /** The requests that come while the new tunnel is set up do not wait for it: the old one still works. */
    @Test fun negative_requestsGoOnInTheTunnelWhileItsReplacementIsSetUp() = requestsGoOn(records = false)

    @Test fun negative_requestsToARecordsEndpointGoOnInTheTunnelWhileItsReplacementIsSetUp() = requestsGoOn(records = true)

    private fun requestsGoOn(records: Boolean) =
        test(Second.Hold, records) { w ->
            assertEquals("0", w.get())
            w.leave(this)
            val opener = async { w.get() }
            withTimeout(10.seconds) { w.turnedAway.first { it == 1 } }
            assertEquals(List(3) { "0" }, List(3) { async { w.get() } }.awaitAll())
            assertEquals(1, w.turnedAway.value, "one replacement at a time")
            // the opener gives up: the tunnel stays, and the next request tries again
            opener.cancelAndJoin()
            w.second = Second.Serve
            withTimeout(10.seconds) { while (w.get() != "1") yield() } // "0" while the cancelled setup is being undone
            assertEquals(3, w.proxy.accepted.value.size)
            assertEquals(1, w.pool.connectionsForTest().size)
        }

    /** The tunnel ends while its replacement is being set up, and the replacement fails: the request opens one of its own. */
    @Test fun negative_aTunnelThatEndsDuringItsReplacementIsNotUsed() =
        test(Second.Hold, engine = { connectTimeout = 20.seconds }) { w ->
            assertEquals("0", w.get())
            w.leave(this)
            val opener = async { w.get() }
            withTimeout(10.seconds) { w.turnedAway.first { it == 1 } }
            w.second = Second.Serve
            val old = w.pool.connectionsForTest().single()
            w.proxy
                .connection(0)
                .quic
                .close()
            withTimeout(10.seconds) { old.closed.await() }
            assertEquals("1", w.get(), "the pool's next connection")
            w.proxy
                .connection(1)
                .quic
                .close() // the replacement's setup fails now
            assertEquals("1", opener.await(), "it takes the pool's connection")
            assertEquals(1, w.pool.connectionsForTest().size)
        }

    /** `closeHttp3Connections()` reaches a replacement being set up: it serves the request that opened it, and closes with it. */
    @Test fun negative_aReplacementSetUpAcrossCloseHttp3ConnectionsIsNotPooled() =
        test { w ->
            assertEquals("0", w.get())
            w.leave(this)
            val reached = CompletableDeferred<Unit>()
            val go = CompletableDeferred<Unit>()
            w.pool.setupMadeForTest = {
                reached.complete(Unit)
                go.await()
            }
            val opener = async { w.get() }
            withTimeout(10.seconds) { reached.await() }
            w.client.closeHttp3Connections()
            go.complete(Unit)
            assertEquals("1", opener.await())
            w.proxy.connection(1).ended()
            w.pool.setupMadeForTest = null
            assertEquals("2", w.get())
        }

    /** A tunnel whose proxy is not going is left alone, and one that replaced another can be replaced in turn. */
    @Test fun eachTunnelIsReplacedOnce() =
        test { w ->
            repeat(3) { n ->
                assertEquals("$n", w.get())
                assertEquals("$n", w.get())
                assertEquals(n + 1, w.proxy.accepted.value.size)
                w.leave(this, n)
            }
            assertEquals("3", w.get())
            assertTrue(w.proxy.accepted.value.size == 4)
            for (n in 0..2) w.proxy.connection(n).ended()
        }
}
