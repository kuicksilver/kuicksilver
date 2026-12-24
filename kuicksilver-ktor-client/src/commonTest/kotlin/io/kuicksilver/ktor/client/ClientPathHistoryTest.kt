// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.Url
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.client.h3.PATH_HISTORY_MILLIS
import io.kuicksilver.ktor.client.h3.QuicPath
import io.kuicksilver.ktor.network.TcpAddress
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * RFC 8305 section 4, "This historical data MUST NOT be used across different network interfaces and SHOULD be flushed
 * whenever a device changes the network to which it is attached", for the RTTs the h3/h1 race takes its head start from: the
 * engine told of networks and the one that is not. The time is the test's.
 */
class ClientPathHistoryTest {
    private val loopback = TcpAddress(byteArrayOf(127, 0, 0, 1), 0)

    /** A client in [Http3Discovery.Preferred] mode and a server that is two origins, [a] and [b]. */
    private class Scene(
        val c: HttpClient,
        port: Int,
        private val headStarts: List<Pair<HttpProtocolVersion, Duration>>,
        private val settled: MutableStateFlow<Int>,
    ) {
        val engine = c.engine as KuicksilverEngine
        val a = "https://server.test:$port/"
        val b = "https://127.0.0.1:$port/"
        val path = TcpAddress(byteArrayOf(127, 0, 0, 1), port)

        /** The head start of a call to [url] on a new connection, once its HTTP/3 setup recorded what it measured. */
        suspend fun race(url: String): Duration {
            engine.h3.dropConnectionsForTest().forEach { it.close() }
            val races = headStarts.size
            val before = settled.value
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(races + 1, headStarts.size, "no race")
            val (winner, headStart) = headStarts.last()
            if (winner != HttpProtocolVersion.HTTP_3_0) settled.first { it > before }
            return headStart
        }

        fun origin(url: String) = originKeyOf(Url(url))

        /** The last connection to [url]'s origin measured an RTT of 1 s: a head start of 1.5 s, where it counts. */
        suspend fun slow(url: String) =
            engine.altSvcLock.withLock { engine.rtts.remember(origin(url), 1.seconds, QuicPath(path, path.withPort(0))) }

        suspend fun kept(url: String) = engine.altSvcLock.withLock { engine.rtts.find(origin(url)) }
    }

    private fun scene(
        engine: KuicksilverEngineConfig.() -> Unit,
        block: suspend Scene.() -> Unit,
    ) = h3Test {
        val (server, port) = testServer(configure = { http3 { } }) { routing { get("/") { call.respondText("ok") } } }
        val headStarts = ArrayList<Pair<HttpProtocolVersion, Duration>>()
        val settled = MutableStateFlow(0)
        try {
            testClient(Http3Discovery.Preferred, engine = {
                familyResolverForTest = { _, v6 -> if (v6) emptyList() else listOf(loopback) }
                observability {
                    eventListener =
                        object : KuicksilverEventListener() {
                            override fun raceEnded(
                                request: HttpRequestData,
                                winner: HttpProtocolVersion,
                                headStart: Duration,
                                h3Failure: Throwable?,
                            ) {
                                headStarts += winner to headStart
                            }
                        }
                }
                engine()
            }).use { c ->
                val scene = Scene(c, port, headStarts, settled)
                scene.engine.raceLoserSettledForTest = { settled.update { it + 1 } }
                scene.race(scene.a) // QUIC works here
                scene.block()
            }
        } finally {
            server.stop(100, 500)
        }
    }

    /** Without a source of networks an RTT counts for an hour. */
    @Test fun negative_withoutNetworksAnRttEndsOnItsOwn() {
        var now = 0L
        scene({ historyMillisForTest = { now } }) {
            slow(a)
            now += PATH_HISTORY_MILLIS - 1
            assertEquals(1500.milliseconds, race(a))
            slow(a)
            now += PATH_HISTORY_MILLIS
            assertEquals(250.milliseconds, race(a), "an RTT of an hour ago")
            assertNotNull(kept(a), "the race measured a new one")
        }
    }

    /** Without a source of networks an RTT still stays on its interface: the system sends from another address now. */
    @Test fun negative_withoutNetworksAnRttStaysOnItsInterface() {
        var source = loopback
        scene({ sourceForTest = { source } }) {
            slow(a)
            assertEquals(1500.milliseconds, race(a))
            slow(a)
            source = TcpAddress(byteArrayOf(10, 0, 0, 9), 0)
            assertEquals(250.milliseconds, race(a), "an RTT of another interface")
        }
    }

    /** A change of `networkId` drops the RTTs and what is known of the addresses, at once and for every origin. */
    @Test fun negative_aNewNetworkStartsWithoutHistory() {
        var network = "wifi"
        scene({
            network { networkId = { network } }
            http3 { earlyData { enabled = true } }
        }) {
            slow(a)
            assertEquals(1500.milliseconds, race(a))
            slow(a)
            assertTrue(engine.h3.reachabilityForTest.answers(QuicPath(path, loopback)))
            network = "cellular"
            engine.checkNetwork()
            assertNull(kept(a))
            assertFalse(engine.h3.reachabilityForTest.answers(QuicPath(path, loopback)))
            race(b) // QUIC works on the new network
            assertEquals(250.milliseconds, race(a), "an RTT of the network before")
        }
    }

    /** A setup that began on the network before measures that one: its RTT is not the new network's. */
    @Test fun negative_aSetupOfTheNetworkBeforeRecordsNoRttOnTheNewOne() {
        var network = "wifi"
        scene({ network { networkId = { network } } }) {
            engine.h3.dropConnectionsForTest().forEach { it.close() }
            val before = engine.rtts
            val settled = CompletableDeferred<Unit>()
            val setupMayRun = CompletableDeferred<Unit>()
            engine.h3.beforeSetupForTest = { setupMayRun.await() }
            engine.raceLoserSettledForTest = { settled.complete(Unit) }
            assertEquals("ok", c.get(a).bodyAsText()) // TCP won, the setup goes on
            network = "cellular"
            engine.checkNetwork()
            setupMayRun.complete(Unit)
            settled.await()
            assertNull(kept(a))
            assertNotSame(before, engine.rtts)
        }
    }

    /**
     * The networks `http3 { migration }` follows: what was measured before the first one was known goes when it is, as for
     * the alternatives.
     */
    @Test fun negative_whatWasMeasuredBeforeTheNetworkWasKnownGoes() {
        val known = CompletableDeferred<Unit>()
        val networks =
            flow<Any?> {
                known.await()
                emit("wifi")
                awaitCancellation()
            }
        scene({ http3 { migration = following(networks) } }) {
            slow(a)
            assertNull(engine.checkNetwork())
            assertNotNull(kept(a))
            known.complete(Unit)
            while (engine.checkNetwork() == null) yield()
            assertNull(kept(a))
            slow(a)
            engine.checkNetwork()
            assertNotNull(kept(a), "the same network: nothing changed")
        }
    }

    private fun following(networks: Flow<Any?>) =
        object : Http3ConnectionMigration {
            // refused: the connection stays on its socket
            override fun start(
                connection: io.kuicksilver.quic.QuicConnection,
                scope: kotlinx.coroutines.CoroutineScope,
            ) = error("this test follows no network")

            override val networks = networks
        }
}
