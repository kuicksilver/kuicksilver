// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** The h3/h1 connection race (RFC 8305 section 5, RFC 7838 section 2.4) against servers whose QUIC side never answers. */
class ClientRaceTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * An idle pooled HTTP/1.1 connection the race hands out is a pooled connection: when the server closed it, an
     * idempotent request gets the same one transparent retry as on the plain HTTP/1.1 path (RFC 9112 section 9.3.1).
     * Before, the race's connection counted as fresh and the GET failed.
     */
    @Test fun staleConnectionFromTheRaceIsRetried() =
        clientTest {
            val served = ArrayList<String>()
            tlsH1WithSilentUdp(handler = { index, input, output ->
                served += "$index:${readRequest(input)}"
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                if (index == 0) {
                    served += "$index:${readRequest(input)}" // the second request on the pooled connection: closed unanswered
                } else {
                    readRequest(input)
                }
            }) { port ->
                // the HTTP/3 setup stays pending (UDP is silent), so the race runs again for the second request
                testClient(Http3Discovery.Preferred, engine = { connectTimeout = 30.seconds }).use { c ->
                    val r1 = c.get("https://127.0.0.1:$port/1")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r1.version)
                    assertEquals("ok", r1.bodyAsText())
                    val r2 = c.get("https://127.0.0.1:$port/2")
                    assertEquals("ok", r2.bodyAsText())
                    // the stale connection's retry counts as an attempt (ProtocolDiagnostics)
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    assertEquals(2, r2.kuicksilverDiagnostics?.attempts)
                }
            }
            assertEquals(listOf("0:GET /1 HTTP/1.1", "0:GET /2 HTTP/1.1", "1:GET /2 HTTP/1.1"), served)
        }

    /**
     * Happy Eyeballs: both sides of the h3/h1 race connect to what one resolution gave (RFC 8305 section 3 resolves once
     * per connection attempt), not one lookup each.
     */
    @Test fun raceResolvesTheNameOnce() =
        clientTest {
            val lookups = ArrayList<Pair<String, Int>>()
            tlsH1WithSilentUdp(handler = { _, input, output ->
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                readRequest(input)
            }) { port ->
                testClient(Http3Discovery.Preferred, engine = {
                    connectTimeout = 30.seconds
                    resolverForTest = { host, p ->
                        lookups += host to p
                        listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p))
                    }
                }).use { c ->
                    val r = c.get("https://server.test:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("ok", r.bodyAsText())
                }
            }
            assertEquals(1, lookups.size, "lookups: $lookups")
        }

    /**
     * `close()` lets the calls already made finish, and such a call may still have to connect: its HTTP/3 setup runs,
     * also when the engine's background scope ended meanwhile. Before, the setup was started in that ended scope and so
     * was cancelled at birth, which the race took for its own cancellation: with `RaceHeadStart.NoRace`, or with TCP
     * failing too, the call never returned (and the engine's cleanup with it).
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_aCallInFlightAtCloseStillSetsUpHttp3() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val started = CompletableDeferred<Unit>()
                val network = CompletableDeferred<Unit>()
                val c =
                    testClient(Http3Discovery.Preferred, engine = {
                        http3 {
                            expert { raceHeadStart = RaceHeadStart.NoRace }
                            // the call waits for the source's first network: where the test holds it while it closes the client
                            migration =
                                following(
                                    flow {
                                        network.await()
                                        emit("wifi")
                                        awaitCancellation()
                                    },
                                )
                        }
                        observability {
                            eventListener =
                                object : KuicksilverEventListener() {
                                    override fun callStart(request: io.ktor.client.request.HttpRequestData) {
                                        started.complete(Unit)
                                    }
                                }
                        }
                    })
                val engine = c.engine as KuicksilverEngine
                engine.firstNetworkDeadline = TimeSource.Monotonic.markNow() + 50.seconds
                coroutineScope {
                    val call = async { c.get("https://127.0.0.1:$port/") }
                    started.await() // in flight: close() lets it finish
                    c.close()
                    engine.backgroundJobForTest.join()
                    network.complete(Unit)
                    val r = withTimeout(20.seconds) { call.await() }
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                    assertEquals("ok", r.bodyAsText())
                }
                withTimeout(20.seconds) { engine.cleanup.join() }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A call cancelled while its setups race leaves the QUIC one running, and its outcome still has an owner: a setup that
     * then fails marks the alternative broken, so the next call goes over TCP at once. Before, nothing was marked, and
     * with `RaceHeadStart.NoRace` and a request timeout below the connect timeout every call timed out on a network that
     * drops UDP, TCP never tried.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_aCancelledCallsQuicSetupStillMarksTheAlternative() =
        clientTest {
            tlsH1WithSilentUdp(handler = { _, input, output ->
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                readRequest(input)
            }) { port ->
                testClient(Http3Discovery.Preferred, engine = {
                    connectTimeout = 1.seconds
                    http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val settingUp = CompletableDeferred<Unit>()
                    val settled = CompletableDeferred<Unit>()
                    engine.h3.beforeSetupForTest = { settingUp.complete(Unit) }
                    engine.raceLoserSettledForTest = { settled.complete(Unit) }
                    coroutineScope {
                        val call = launch { c.get("https://127.0.0.1:$port/") }
                        settingUp.await()
                        call.cancelAndJoin()
                    }
                    withTimeout(20.seconds) { settled.await() } // the setup ran into the connect timeout without its call
                    assertEquals(0, engine.altSvcLevelForTest("https://127.0.0.1:$port", "127.0.0.1:$port"))
                    val r = withTimeout(20.seconds) { c.get("https://127.0.0.1:$port/") }
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals("ok", r.bodyAsText())
                    assertEquals(ProtocolReason.BrokenAlternative, r.kuicksilverDiagnostics?.reason)
                }
            }
        }

    /**
     * `close()` ends the QUIC setup a cancelled call left behind, as it ends one that lost its race: no call waits for it.
     * Before, the cleanup waited for that setup's own bound, here the connect timeout.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_closeEndsTheQuicSetupOfACancelledCall() =
        clientTest {
            tlsH1WithSilentUdp(handler = { _, input, _ -> readRequest(input) }) { port ->
                val c =
                    testClient(Http3Discovery.Preferred, engine = {
                        connectTimeout = 50.seconds
                        http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                    })
                val engine = c.engine as KuicksilverEngine
                val settingUp = CompletableDeferred<Unit>()
                val settled = CompletableDeferred<Unit>()
                engine.h3.beforeSetupForTest = { settingUp.complete(Unit) }
                engine.raceLoserSettledForTest = { settled.complete(Unit) }
                coroutineScope {
                    val call = launch { c.get("https://127.0.0.1:$port/") }
                    settingUp.await()
                    call.cancelAndJoin()
                }
                c.close()
                withTimeout(20.seconds) {
                    engine.cleanup.join()
                    settled.await() // the settlement ended with it, marking nothing
                }
                assertEquals(-1, engine.altSvcLevelForTest("https://127.0.0.1:$port", "127.0.0.1:$port"))
            }
        }

    /**
     * Calls made at once share one QUIC setup, and its failure is one failed trial of the alternative: one mark at the
     * first level, one `altSvcMarkedBroken`, however many calls waited for it.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_callsThatShareAFailedSetupMarkTheAlternativeOnce() =
        clientTest {
            val calls = 4
            tlsH1WithSilentUdp(handler = { _, input, output ->
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                readRequest(input)
            }) { port ->
                val marks = MutableStateFlow(0)
                testClient(Http3Discovery.Preferred, engine = {
                    connectTimeout = 2.seconds
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun altSvcMarkedBroken(
                                    origin: String,
                                    alternative: String,
                                ) = marks.update { it + 1 }
                            }
                    }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val setupMayRun = CompletableDeferred<Unit>()
                    val settled = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = { setupMayRun.await() } // every call joins the setup before it fails
                    engine.raceLoserSettledForTest = { settled.update { it + 1 } }
                    coroutineScope {
                        val served = List(calls) { i -> async { c.get("https://127.0.0.1:$port/$i").version } }
                        for (v in served) assertEquals(HttpProtocolVersion.HTTP_1_1, v.await())
                        setupMayRun.complete(Unit)
                    }
                    withTimeout(20.seconds) { settled.first { it == calls } }
                    assertEquals(0, engine.altSvcLevelForTest("https://127.0.0.1:$port", "127.0.0.1:$port"))
                    assertEquals(1, marks.value, "altSvcMarkedBroken events")
                }
            }
        }

    /**
     * A mark says HTTP/3 failed on the network in use: a QUIC setup started on the network before says nothing of it, also
     * for a call of the new network that waited for that setup. A setup of the new network marks as ever.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_aSetupOfTheNetworkBeforeMarksNothingOnTheNewOne() =
        clientTest {
            tlsH1WithSilentUdp(handler = { _, input, output ->
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                readRequest(input)
            }) { port ->
                val network = MutableStateFlow("wifi")
                testClient(Http3Discovery.Preferred, engine = {
                    connectTimeout = 1.seconds
                    network { networkId = { network.value } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val setupMayRun = CompletableDeferred<Unit>()
                    val settled = MutableStateFlow(0)
                    engine.h3.beforeSetupForTest = { setupMayRun.await() }
                    engine.raceLoserSettledForTest = { settled.update { it + 1 } }
                    val origin = "https://127.0.0.1:$port"
                    assertEquals(HttpProtocolVersion.HTTP_1_1, c.get("$origin/1").version) // TCP won, the setup goes on
                    network.value = "cellular"
                    assertEquals(HttpProtocolVersion.HTTP_1_1, c.get("$origin/2").version) // waits for that setup too
                    setupMayRun.complete(Unit)
                    withTimeout(20.seconds) { settled.first { it == 2 } }
                    assertEquals(-1, engine.altSvcLevelForTest(origin, "127.0.0.1:$port"), "marked by the network before")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, c.get("$origin/3").version)
                    withTimeout(20.seconds) { settled.first { it == 3 } }
                    assertEquals(0, engine.altSvcLevelForTest(origin, "127.0.0.1:$port"), "the new network's own setup")
                }
            }
        }

    private fun following(networks: kotlinx.coroutines.flow.Flow<Any?>) =
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        object : Http3ConnectionMigration {
            // refused: the connection stays on its socket (the engine logs it at Info)
            override fun start(
                connection: io.kuicksilver.quic.QuicConnection,
                scope: kotlinx.coroutines.CoroutineScope,
            ) = error("this test follows no network")

            override val networks = networks
        }
}
