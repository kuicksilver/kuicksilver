// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.url
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.beforeTransportClosedForTest
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** Connection limits, queueing and idle cleanup of the engine against a real server. */
class ClientPoolTest {
    /**
     * A server engine that permits [streams] request streams, below the 100 of RFC 9114 section 6.1 that the engine holds
     * a server to (the test seam lets it start), so a few requests exhaust the client's stream credit.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private suspend fun fewStreamsServer(
        streams: Long,
        module: io.ktor.server.application.Application.() -> Unit,
    ): Pair<TestServer, Int> =
        testServer(
            configure = {
                allowFewerBidiStreamsForTest = true
                http3 { quic { maxBidiStreams = streams } }
            },
            module = module,
        )

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Requests in the server handler at once, and the most seen; [gate] opens once [limit] are inside. */
    private class Concurrency(
        val limit: Int,
    ) {
        val inside = AtomicInt(0)
        val most = AtomicInt(0)
        val gate = CompletableDeferred<Unit>()
        val ports = HashSet<Int>()

        suspend fun enter(port: Int) {
            val n = inside.addAndFetch(1)
            while (true) {
                val m = most.load()
                if (n <= m || most.compareAndSet(m, n)) break
            }
            synchronizedAdd(port)
            if (n >= limit) gate.complete(Unit)
            gate.await()
            inside.addAndFetch(-1)
        }

        private val lock = AtomicInt(0)

        private fun synchronizedAdd(port: Int) {
            while (!lock.compareAndSet(0, 1)) {
                // a few nanoseconds
            }
            ports += port
            lock.store(0)
        }
    }

    /** Polls [condition] until it holds; [withTimeout] bounds the wait, the short delay is only the polling step. */
    private suspend fun eventually(condition: suspend () -> Boolean) =
        withTimeout(10.seconds) {
            while (!condition()) delay(10)
        }

    /**
     * A host name is case-insensitive (RFC 9110 section 4.2.3: "The scheme and host are case-insensitive and normally
     * provided in lowercase"), so `https://SERVER.test` and `https://server.test` are one origin: their requests share
     * its one HTTP/2 connection (RFC 9113 section 9.1: "Clients SHOULD NOT open more than one HTTP/2 connection to a given
     * host and port pair") and its one HTTP/3 connection (RFC 9114 section 3.3: "Clients SHOULD NOT open more than one
     * HTTP/3 connection to a given IP address and UDP port"), and over HTTP/1.1 the idle connection one of them left is
     * the other's. Before, the pools keyed their connections by the host as the URL spelled it and opened one each.
     */
    @Test fun negative_hostCaseDoesNotSplitTheConnectionsOfAnOrigin() =
        clientTest {
            val spellings = listOf("server.test", "SERVER.test", "Server.Test")
            val local: KuicksilverEngineConfig.() -> Unit = {
                resolverForTest = { _, p ->
                    listOf(
                        io.kuicksilver.ktor.network
                            .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                    )
                }
            }
            // HTTP/2
            tlsH2WithSilentUdp(onRequest = { _, r ->
                r.respond(200, listOf("content-type" to "text/plain"))
                r.sendBody(
                    io.ktor.utils.io
                        .ByteReadChannel("h2".encodeToByteArray()),
                )
            }) { port, log ->
                testClient(engine = local).use { c ->
                    for (host in spellings) assertEquals("h2", c.get("https://$host:$port/").bodyAsText())
                    assertEquals(1, log.acceptCount, "one HTTP/2 connection for the origin")
                }
            }
            // HTTP/1.1
            var accepted = 0
            tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, output ->
                accepted++
                while (readRequest(input).isNotEmpty()) {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                    output.flush()
                }
            }) { port ->
                testClient(engine = local).use { c ->
                    for (host in spellings) assertEquals("h1", c.get("https://$host:$port/").bodyAsText())
                }
            }
            assertEquals(1, accepted, "the idle HTTP/1.1 connection is reused")
            // HTTP/3
            if (!quicServerExpected) return@clientTest
            coroutineScope {
                val ep = h3Origin()
                try {
                    testClient(Http3Discovery.H3Only, engine = local).use { c ->
                        for (host in spellings) assertEquals("h3", c.get("https://$host:${ep.localAddress.port}/").bodyAsText())
                        assertEquals(1, (c.engine as KuicksilverEngine).h3.connectionsForTest().size, "one HTTP/3 connection")
                        assertEquals(1L, ep.stats.connectionsCreated)
                    }
                } finally {
                    ep.close()
                    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
                }
            }
        }

    /**
     * The attack on the host-case rule: state the HTTP/3 pool keeps per host under a name the engine passes in from the
     * URL, not from a target, is keyed the same way. The resumption backoff after a server's connection ID change is
     * marked from the call's failure path with the URL's host and read back for the target's.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_theResumptionBackoffOfAHostIgnoresItsCase() =
        clientTest {
            testClient(Http3Discovery.H3Only).use { c ->
                val h3 = (c.engine as KuicksilverEngine).h3
                val marked = ArrayList<String>()
                h3.noResumptionMarkedForTest = { marked += it }
                h3.onResumedServerCidChange(
                    "SERVER.Test",
                    io.kuicksilver.quic.QuicException.ConnectionLost
                        .ServerConnectionIdChanged(resumptionOffered = true),
                )
                assertEquals(listOf("server.test"), marked)
                assertEquals(
                    "server.test",
                    io.kuicksilver.ktor.client.h3
                        .H3Target("SERVER.Test", "Alt.Example", 443)
                        .originHost,
                )
                assertEquals(
                    "server.test|alt.example:443",
                    io.kuicksilver.ktor.client.h3
                        .H3Target("SERVER.Test", "Alt.Example", 443)
                        .key,
                )
            }
        }

    /** Pins the wiring: the engine's resumption backoff reads the boot clock, not another one. */
    @Test
    fun negative_theEnginesResumptionBackoffRunsOnTheBootClock() =
        clientTest {
            testClient(Http3Discovery.H3Only).use { c ->
                val backoff = (c.engine as KuicksilverEngine).h3.noResumption
                val before = bootTimeMillis()
                val read = backoff.clockForTest()
                val after = bootTimeMillis()
                assertTrue(read in before..after, "$read in $before..$after")
            }
        }

    /**
     * A route's HTTP_1_1_REQUIRED backoff (RFC 9113 section 7) is forgotten on a network change, as the broken alternatives
     * and the resumption backoff are: the next network may reach a server (or a middlebox) that speaks HTTP/2. Before, the
     * refusal outlived every change, for up to 2 days, and a request that went over TCP alone (HTTP/3 off here) never
     * looked at the network.
     */
    @Test fun negative_aNetworkChangeForgetsTheHttp11RequiredRoutes() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val network = kotlin.concurrent.atomics.AtomicReference("wifi")
                testClient(engine = { network { networkId = { network.load() } } }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    assertEquals("ok", c.get(url).bodyAsText())
                    val refused = (c.engine as KuicksilverEngine).h1.h2Refused
                    refused.mark("refused.test")
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertTrue(refused.isRefused("refused.test"), "the same network keeps it")
                    network.store("cellular")
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertFalse(refused.isRefused("refused.test"), "the change forgot it")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A TCP-only request looks at the network since 0.3.0 final; a `networkId` that throws fails none of them, as it failed
     * none before: it is logged once (Warn) and the request goes on.
     */
    @Test fun negative_aThrowingNetworkIdFailsNoTcpRequest() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val warned = kotlin.concurrent.atomics.AtomicInt(0)
                val log =
                    object : io.kuicksilver.quic.KuicksilverLogger {
                        override fun isEnabled(level: io.kuicksilver.quic.LogLevel) = level >= io.kuicksilver.quic.LogLevel.Warn

                        override fun log(
                            level: io.kuicksilver.quic.LogLevel,
                            message: String,
                            cause: Throwable?,
                        ) {
                            if ("network could not be checked" in message) warned.addAndFetch(1)
                        }
                    }
                testClient(engine = {
                    network { networkId = { error("no network") } }
                    observability { logger = log }
                }).use { c ->
                    repeat(3) { assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText()) }
                }
                assertEquals(1, warned.load(), "once per 5 minutes")
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An [AltSvcStore] that keeps throwing while the network is recorded fails no request: `Auto` goes over TCP without
     * Alt-Svc (none used, none learned) until the store works, with one warning; `H3Only`, `Preferred` and the hosts in
     * `http3 { hints }`, which read no Alt-Svc, go on over HTTP/3 (before, H3Only failed, and Preferred and the hints went
     * over TCP).
     */
    @Test fun negative_aStoreThatKeepsThrowingSendsAutoOverTcp() =
        clientTest {
            val (server, port) =
                testServer {
                    routing {
                        get("/") {
                            call.response.headers.append("Alt-Svc", "h3=\":${call.request.local.localPort}\"")
                            call.respondText("ok")
                        }
                    }
                }
            try {
                val inner = InMemoryAltSvcStore()
                val store =
                    object : AltSvcStore by inner {
                        override var networkId: String?
                            get() = inner.networkId
                            set(_) = error("store unavailable")
                    }
                val warned = AtomicInt(0)
                val lastWarning = kotlin.concurrent.atomics.AtomicReference("")
                val log =
                    object : io.kuicksilver.quic.KuicksilverLogger {
                        override fun isEnabled(level: io.kuicksilver.quic.LogLevel) = level >= io.kuicksilver.quic.LogLevel.Warn

                        override fun log(
                            level: io.kuicksilver.quic.LogLevel,
                            message: String,
                            cause: Throwable?,
                        ) {
                            if ("Alt-Svc store" in message) {
                                warned.addAndFetch(1)
                                lastWarning.store(message)
                            }
                        }
                    }
                val url = "https://127.0.0.1:$port/"
                testClient(Http3Discovery.Auto, engine = {
                    network { networkId = { "wifi" } }
                    http3 { altSvcStore = store }
                    observability { logger = log }
                }).use { c ->
                    repeat(3) {
                        val r = c.get(url)
                        assertEquals("ok", r.bodyAsText())
                        assertTrue(r.version != HttpProtocolVersion.HTTP_3_0, "${r.version}")
                        // over TCP because the store is behind, not for want of an alternative: without the diversion
                        // the request takes Auto's own path, which also ends over TCP here (no Alt-Svc ever used)
                        assertEquals(ProtocolReason.AltSvcStoreFailed, r.kuicksilverDiagnostics?.reason, "the reason")
                    }
                    assertEquals(emptyList(), inner.get(AltSvcStore.originOf(io.ktor.http.Url(url))), "no Alt-Svc learned")
                }
                assertEquals(1, warned.load(), lastWarning.load())
                assertTrue("without Alt-Svc (over TCP" in lastWarning.load(), lastWarning.load())
                assertTrue(
                    "H3Only, Preferred and hinted requests and a WebTransport session go on" in lastWarning.load(),
                    lastWarning.load(),
                )
                val modes: List<Pair<Http3Discovery, KuicksilverEngineConfig.() -> Unit>> =
                    listOf(
                        Http3Discovery.H3Only to {},
                        Http3Discovery.Preferred to {},
                        Http3Discovery.Auto to { http3 { hints = setOf(HostPort("127.0.0.1", port)) } },
                    )
                for ((mode, more) in modes) {
                    testClient(mode, engine = {
                        network { networkId = { "wifi" } }
                        // Preferred and the hints race HTTP/3 against TCP: on a network where QUIC was never confirmed TCP
                        // starts after 10 ms, and on a slow device (the API 24 emulator) it won, so the response came over
                        // HTTP/1.1 with nothing wrong. TCP only once HTTP/3 failed: the version then says which path the
                        // request took, and the store's Auto-only diversion (straight to TCP, no race) is still caught
                        http3 {
                            altSvcStore = store
                            expert { raceHeadStart = RaceHeadStart.NoRace }
                        }
                        more()
                    }).use { c ->
                        val r = c.get(url)
                        assertEquals("ok", r.bodyAsText())
                        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version, "$mode")
                        assertEquals(emptyList(), inner.get(AltSvcStore.originOf(io.ktor.http.Url(url))), "no Alt-Svc learned")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An app's [AltSvcStore] that throws while the network is recorded loses no network change: the proxy answers kept on the
     * old network are still forgotten, a later change is still seen, and the store is brought up to date once it works.
     */
    @Test fun negative_aThrowingAltSvcStoreLosesNoNetworkChange() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val network = kotlin.concurrent.atomics.AtomicReference("wifi")
                val storeThrows = kotlin.concurrent.atomics.AtomicBoolean(true)
                val inner = InMemoryAltSvcStore()
                val store =
                    object : AltSvcStore by inner {
                        override var networkId: String?
                            get() = inner.networkId
                            set(value) {
                                if (storeThrows.load()) error("store unavailable")
                                inner.networkId = value
                            }

                        override fun clearNonPersistent() {
                            if (storeThrows.load()) error("store unavailable")
                            inner.clearNonPersistent()
                        }
                    }
                val calls = kotlin.concurrent.atomics.AtomicInt(0)
                testClient(engine = {
                    network { networkId = { network.load() } }
                    http3 { altSvcStore = store }
                    proxies {
                        resolver =
                            ProxyResolver {
                                calls.addAndFetch(1)
                                null
                            }
                    }
                }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    repeat(2) { assertEquals("ok", c.get(url).bodyAsText()) }
                    assertEquals(1, calls.load())
                    network.store("cellular")
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertEquals(2, calls.load(), "the change is seen although the store threw")
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertEquals(2, calls.load(), "one change, cleared once")
                    network.store("ethernet")
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertEquals(3, calls.load(), "a later change is seen too")
                    storeThrows.store(false)
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertEquals("ethernet", inner.networkId, "the store catches up once it works")
                    assertEquals(3, calls.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A request that comes while another applies a network change waits until that change's clears are done: once the new
     * network is recorded, no request goes on with the old network's state (here, the proxy answer kept).
     */
    @Test fun negative_aRequestDuringANetworkChangeWaitsForItsClears() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val network = kotlin.concurrent.atomics.AtomicReference("wifi")
                testClient(engine = {
                    network { networkId = { network.load() } }
                    proxies { resolver = ProxyResolver { null } }
                }).use { c ->
                    coroutineScope {
                        val engine = c.engine as KuicksilverEngine
                        val url = "https://127.0.0.1:$port/"
                        assertEquals("ok", c.get(url).bodyAsText())
                        val entered = CompletableDeferred<Unit>()
                        val gate = CompletableDeferred<Unit>()
                        engine.networkClearsForTest = {
                            entered.complete(Unit)
                            gate.await()
                        }
                        network.store("cellular")
                        val a = async { c.get(url).bodyAsText() }
                        withTimeout(10.seconds) { entered.await() }
                        engine.networkClearsForTest = null
                        val b = async { c.get(url).bodyAsText() }
                        assertEquals(null, kotlinx.coroutines.withTimeoutOrNull(500.milliseconds) { b.await() }, "waits for the clears")
                        gate.complete(Unit)
                        assertEquals("ok", withTimeout(10.seconds) { a.await() })
                        assertEquals("ok", withTimeout(10.seconds) { b.await() })
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The request that saw a network change finishes its clears although it is cancelled while they run. */
    @Test fun negative_aCancelledRequestStillFinishesTheClearsOfAChange() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val network = kotlin.concurrent.atomics.AtomicReference("wifi")
                val calls = AtomicInt(0)
                testClient(engine = {
                    network { networkId = { network.load() } }
                    proxies {
                        resolver =
                            ProxyResolver {
                                calls.addAndFetch(1)
                                null
                            }
                    }
                }).use { c ->
                    coroutineScope {
                        val engine = c.engine as KuicksilverEngine
                        val url = "https://127.0.0.1:$port/"
                        assertEquals("ok", c.get(url).bodyAsText())
                        assertEquals(1, calls.load())
                        val entered = CompletableDeferred<Unit>()
                        val gate = CompletableDeferred<Unit>()
                        engine.networkClearsForTest = {
                            entered.complete(Unit)
                            gate.await() // a clear waiting for a lock another coroutine holds
                        }
                        network.store("cellular")
                        val a = launch { c.get(url) }
                        withTimeout(10.seconds) { entered.await() }
                        a.cancel()
                        gate.complete(Unit)
                        withTimeout(10.seconds) { a.join() }
                        engine.networkClearsForTest = null
                        assertEquals("ok", c.get(url).bodyAsText())
                        // asked again on the new network (the cancelled request may have asked once itself, after the clears)
                        assertTrue(calls.load() >= 2, "the old network's proxy answer was cleared: ${calls.load()}")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** An HTTP/3 request reads the network once: the check at its start is the one its HTTP/3 path goes on. */
    @Test fun negative_anHttp3RequestReadsTheNetworkOnce() =
        clientTest {
            val reads = kotlin.concurrent.atomics.AtomicInt(0)
            testClient(Http3Discovery.H3Only, engine = {
                connectTimeout = kotlin.time.Duration.parse("300ms")
                network {
                    networkId = {
                        reads.addAndFetch(1)
                        "wifi"
                    }
                }
            }).use { c ->
                // nothing answers on port 9: the request fails, after its one read
                runCatching { c.get("https://127.0.0.1:9/") }
                assertEquals(1, reads.load())
            }
        }

    /** The proxy answers kept are forgotten on a network change (a PAC script may answer otherwise there). */
    @Test fun aNetworkChangeForgetsTheProxyAnswers() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val network = kotlin.concurrent.atomics.AtomicReference("wifi")
                val calls = kotlin.concurrent.atomics.AtomicInt(0)
                testClient(engine = {
                    network { networkId = { network.load() } }
                    proxies {
                        resolver =
                            ProxyResolver {
                                calls.addAndFetch(1)
                                null
                            }
                    }
                }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    repeat(2) { assertEquals("ok", c.get(url).bodyAsText()) }
                    assertEquals(1, calls.load())
                    network.store("cellular")
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertEquals(2, calls.load(), "asked again on the new network")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Pins the wiring: the HTTP_1_1_REQUIRED routes and the client's expiries (records, NAT64, proxy answers, WPAD
     * failures: [ExpiryClock]'s default) read the boot clock.
     */
    @Test
    fun negative_theEnginesRefusedRoutesAndExpiriesRunOnTheBootClock() =
        clientTest {
            testClient().use { c ->
                val refused = (c.engine as KuicksilverEngine).h1.h2Refused.clockForTest
                for (read in listOf(refused, { ExpiryClock().readForTest() })) {
                    val before = bootTimeMillis()
                    val r = read()
                    val after = bootTimeMillis()
                    assertTrue(r in before..after, "$r in $before..$after")
                }
            }
        }

    /**
     * Pins the wiring: the clocks both pools age their connections on count a sleep the boot clock missed (the JVM), and
     * the class they are made of adds it.
     */
    @Test
    fun negative_thePoolsCountASleepTheBootClockMissed() =
        clientTest {
            testClient().use { c ->
                val engine = c.engine as KuicksilverEngine
                for (clock in listOf(engine.h1.ageClock, engine.h3.clock)) {
                    assertEquals(!bootClockCountsSleep, clock.countsMissedSleepForTest)
                }
            }
            var boot = 5_000L
            var wall = 1_000_000L
            val clock =
                io.kuicksilver.ktor.client.h3
                    .MonotonicMillis(AgeClock({ boot }, { wall }))
            boot += 1_000
            wall += 1_000 + 3_600_000 // an hour asleep
            assertEquals(3_601_000, clock())
        }

    /** Pins the wiring: the HTTP/3 pool's idle and lifetime expiry read the boot clock, so a connection ages in sleep too. */
    @Test
    fun negative_theHttp3PoolAgesOnTheBootClock() =
        clientTest {
            testClient().use { c ->
                val clock = (c.engine as KuicksilverEngine).h3.clock
                // until the boot clock has moved since the pool's was made: a clock that stands still at its origin fails
                do {
                    val before = bootTimeMillis()
                    val read = clock.origin + clock()
                    val after = bootTimeMillis()
                    assertTrue(read in before..after, "$read in $before..$after")
                } while (before < clock.origin + 2)
            }
        }

    /** The one backoff schedule: 5 minutes, doubling at each new mark, 2 days at most. */
    @Test fun theBackoffScheduleDoublesToTwoDays() {
        assertEquals(listOf(5L, 10, 20, 40, 80), (0..4).map { BackoffSchedule.periodMillis(it) / 60_000 })
        assertEquals(5 * 60_000L shl 9, BackoffSchedule.periodMillis(9))
        assertEquals(BackoffSchedule.MAX_MILLIS, BackoffSchedule.periodMillis(10))
        assertEquals(BackoffSchedule.MAX_MILLIS, BackoffSchedule.periodMillis(Int.MAX_VALUE))
        assertEquals(2 * 86_400_000L, BackoffSchedule.MAX_MILLIS)
    }

    @Test fun perRouteLimitHoldsAndEveryRequestCompletes() =
        clientTest {
            val c = Concurrency(limit = 3)
            val (server, port) =
                testServer(plain = true) {
                    routing {
                        get("/") {
                            c.enter(call.request.local.remotePort)
                            call.respondText("ok")
                        }
                    }
                }
            try {
                testClient(engine = { pool { maxConnectionsPerRoute = 3 } }).use { client ->
                    val bodies =
                        coroutineScope {
                            (0 until 24)
                                .map {
                                    async(
                                        Dispatchers.Default,
                                    ) { client.get("http://127.0.0.1:$port/").bodyAsText() }
                                }.awaitAll()
                        }
                    assertEquals(List(24) { "ok" }, bodies)
                    assertEquals(3, c.most.load(), "the server saw at most 3 requests at once, and 3 did come at once")
                    assertTrue(c.ports.size <= 3, "at most 3 sockets ever: ${c.ports}")
                    val pool = (client.engine as KuicksilverEngine).h1.pool
                    assertTrue(pool.liveCount <= 3)
                    assertEquals(0, pool.waiterCount)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun totalLimitHoldsAcrossRoutes() =
        clientTest {
            val c = Concurrency(limit = 2)
            val module: io.ktor.server.application.Application.() -> Unit = {
                routing {
                    get("/") {
                        c.enter(call.request.local.remotePort)
                        call.respondText("ok")
                    }
                }
            }
            val (a, portA) = testServer(plain = true, module = module)
            val (b, portB) = testServer(plain = true, module = module)
            try {
                testClient(engine = {
                    pool { maxConnections = 2 }
                    pool { maxConnectionsPerRoute = 2 }
                }).use { client ->
                    val bodies =
                        coroutineScope {
                            (0 until 20)
                                .map { i ->
                                    async(Dispatchers.Default) {
                                        client.get("http://127.0.0.1:${if (i % 2 == 0) portA else portB}/").bodyAsText()
                                    }
                                }.awaitAll()
                        }
                    assertEquals(20, bodies.count { it == "ok" })
                    assertEquals(2, c.most.load())
                    assertTrue((client.engine as KuicksilverEngine).h1.pool.liveCount <= 2)
                }
            } finally {
                a.stop(100, 500)
                b.stop(100, 500)
            }
        }

    /** Waiting for a free connection counts against the connect timeout, as in the CIO engine. */
    @Test fun waitingBeyondTheConnectTimeoutFails() =
        clientTest {
            val release = CompletableDeferred<Unit>()
            val (server, port) =
                testServer(plain = true) {
                    routing {
                        get("/slow") {
                            release.await()
                            call.respondText("slow")
                        }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                testClient(engine = { pool { maxConnectionsPerRoute = 1 } }) { install(HttpTimeout) }.use { client ->
                    val pool = (client.engine as KuicksilverEngine).h1.pool
                    coroutineScope {
                        val slow = async { client.get("http://127.0.0.1:$port/slow").bodyAsText() }
                        eventually { pool.liveCount == 1 }
                        assertFailsWith<ConnectTimeoutException> {
                            client.get("http://127.0.0.1:$port/") { timeout { connectTimeoutMillis = 200 } }
                        }
                        assertEquals(0, pool.waiterCount, "the timed-out waiter left the queue")
                        release.complete(Unit)
                        assertEquals("slow", slow.await())
                    }
                    assertEquals("ok", client.get("http://127.0.0.1:$port/").bodyAsText())
                    assertEquals(1, pool.liveCount, "one connection, reused; nothing was counted twice")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun idleConnectionsAreClosedAfterTheIdleTimeout() =
        clientTest {
            val (server, port) = testServer(plain = true) { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(engine = { pool { idleTimeout = 200.milliseconds } }).use { client ->
                    val pool = (client.engine as KuicksilverEngine).h1.pool
                    assertEquals("ok", client.get("http://127.0.0.1:$port/").bodyAsText())
                    eventually { pool.liveCount == 0 }
                    assertEquals(0, pool.routeCount, "the route left the map with its last connection")
                    assertEquals("ok", client.get("http://127.0.0.1:$port/").bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The peer allows 2 streams: 12 requests share the one connection, waiting for MAX_STREAMS credit instead of failing. */
    @Test fun h3RequestsQueueOnExhaustedMaxStreams() =
        h3Test {
            val c = Concurrency(limit = 2)
            val (server, port) =
                fewStreamsServer(2) {
                    routing {
                        get("/") {
                            c.enter(call.request.local.remotePort)
                            call.respondText("ok")
                        }
                    }
                }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    val responses =
                        coroutineScope {
                            (0 until 12).map { async(Dispatchers.Default) { client.get("https://127.0.0.1:$port/") } }.awaitAll()
                        }
                    assertTrue(responses.all { it.version == HttpProtocolVersion.HTTP_3_0 && it.bodyAsText() == "ok" })
                    assertEquals(2, c.most.load(), "never more requests at once than the peer's stream limit")
                    assertEquals(1, (client.engine as KuicksilverEngine).h3.connectionsForTest().size, "one QUIC connection")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A request queued for stream credit is bounded by the request timeout, and leaving the queue costs no credit. */
    @Test fun h3QueuedRequestTimesOutAsRequestTimeout() =
        h3Test {
            val release = CompletableDeferred<Unit>()
            val entered = CompletableDeferred<Unit>()
            val (server, port) =
                fewStreamsServer(1) {
                    routing {
                        get("/slow") {
                            entered.complete(Unit)
                            release.await()
                            call.respondText("slow")
                        }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                testClient(Http3Discovery.H3Only) { install(HttpTimeout) }.use { client ->
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText()) // connected, SETTINGS in
                    coroutineScope {
                        val slow = async { client.get("https://127.0.0.1:$port/slow").bodyAsText() }
                        entered.await() // the slow request holds the one stream
                        assertFailsWith<HttpRequestTimeoutException> {
                            client.get("https://127.0.0.1:$port/") { timeout { requestTimeoutMillis = 300 } }
                        }
                        release.complete(Unit)
                        assertEquals("slow", slow.await())
                    }
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                    assertEquals(1, (client.engine as KuicksilverEngine).h3.connectionsForTest().size)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The call setting up a shared HTTP/3 connection is cancelled: the calls waiting for that setup start their own (H3Only: no fallback). */
    @Test fun aCancelledSetupLeavesTheWaitingCallsToSetUpAgain() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    val inSetup = CompletableDeferred<Unit>()
                    val setups = AtomicInt(0)
                    engine.h3.beforeSetupForTest = {
                        if (setups.addAndFetch(1) == 1) {
                            inSetup.complete(Unit)
                            CompletableDeferred<Unit>().await() // the first setup hangs until its caller is cancelled
                        }
                    }
                    coroutineScope {
                        val first = async { client.get("https://127.0.0.1:$port/").bodyAsText() }
                        inSetup.await()
                        val second = async { client.get("https://127.0.0.1:$port/").bodyAsText() }
                        eventually { engine.h3.setupWaitersForTest.load() == 1 } // the second call waits for the first's setup
                        first.cancel()
                        assertEquals("ok", withTimeout(10.seconds) { second.await() })
                    }
                    assertEquals(2, setups.load(), "the waiting call set up its own connection")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun idleH3ConnectionIsClosedAndForgotten() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.H3Only, engine = { pool { idleTimeout = 200.milliseconds } }).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                    val conn = engine.h3.connectionsForTest().single()
                    eventually { engine.h3.entryCountForTest() == 0 }
                    withTimeout(5.seconds) { conn.closed.await() }
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText()) // a new connection
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun h3ConnectionPastItsLifetimeIsReplaced() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.H3Only, engine = { pool { maxConnectionLifetime = 200.milliseconds } }).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                    val first = engine.h3.connectionsForTest().single()
                    eventually {
                        client.get("https://127.0.0.1:$port/").bodyAsText()
                        engine.h3.connectionsForTest().singleOrNull() !== first
                    }
                    withTimeout(5.seconds) { first.closed.await() } // retired, closed once its requests were done
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A connection whose QUIC transport ended is not handed out again, also before its HTTP/3 session took note (the
     * session learns of the end in a coroutine of its own): the next request opens a new connection instead of failing on
     * the dead one. Seen as the flake of `ClientMigrationTest.negative_noMigrationWithoutConfig`, whose GET right after a
     * lost connection went to HTTP/1.1.
     */
    @Test fun negative_connectionWhoseTransportEndedIsNotReused() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    repeat(ROUNDS) { round ->
                        assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                        val conn = engine.h3.connectionsForTest().single()
                        conn.quic.close()
                        withTimeout(5.seconds) { conn.quic.closed.await() }
                        // at once: the session may not have taken note yet
                        val next = runCatching { client.get("https://127.0.0.1:$port/").bodyAsText() }
                        assertEquals("ok", next.getOrElse { throw AssertionError("round $round: the request after the end failed", it) })
                        assertTrue(engine.h3.connectionsForTest().single() !== conn, "round $round: a new connection")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The same when the transport ends between the connection's lookup and its count in `acquire` (the pool's re-check
     * before a request is handed the connection): the request goes to a new connection. In that step a pool hook closes
     * the transport while a session hook holds the HTTP/3 session's own end handling back, so every round has the
     * transport gone and the connection's `closed` not yet complete when the re-check runs.
     */
    @Test fun negative_connectionWhoseTransportEndsBeforeItIsCountedIsNotUsed() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    val engine = client.engine as KuicksilverEngine
                    var probed = 0
                    repeat(HELD_ROUNDS) { round ->
                        assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                        val conn = engine.h3.connectionsForTest().single()
                        val sessionHeld = CompletableDeferred<Unit>()
                        conn.beforeTransportClosedForTest = { sessionHeld.await() }
                        engine.h3.beforeCountForTest = { c ->
                            if (c === conn) {
                                conn.quic.close()
                                withTimeout(5.seconds) { conn.quic.closed.await() }
                                if (!conn.closed.isCompleted) probed++
                            }
                        }
                        try {
                            val next = runCatching { client.get("https://127.0.0.1:$port/").bodyAsText() }
                            assertEquals("ok", next.getOrElse { throw AssertionError("round $round: the request failed", it) })
                        } finally {
                            engine.h3.beforeCountForTest = null
                            sessionHeld.complete(Unit)
                        }
                        assertTrue(engine.h3.connectionsForTest().single() !== conn, "round $round: a new connection")
                        withTimeout(5.seconds) { conn.closed.await() } // the session took note once let go
                    }
                    assertEquals(HELD_ROUNDS, probed, "every round had the transport gone and `closed` not complete")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The race's HTTP/1.1 side takes the route's idle connection as its caller is cancelled (HTTP/3 won the race meanwhile):
     * the connection goes back to the pool, idle, instead of staying out of it, open, with nobody to close it (the leak
     * sentinel's tcp.socket and ksl.ssl in matrix steps 58 and 76). The pool's wait for a connection watches the route's
     * HTTP/2 state (an https route may use HTTP/2), and a cancellation that reaches that wait's scope as it takes the
     * connection made the scope throw and drop it; here the caller is cancelled as it starts to obtain the connection, so
     * the scope always ends cancelled with the connection taken.
     */
    @Test fun negative_anIdleConnectionTakenAsTheCallerIsCancelledGoesBackToThePool() =
        clientTest {
            val (server, port) = testServer(configure = { http3 { enabled = false } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(null).use { client ->
                    val h1 = (client.engine as KuicksilverEngine).h1
                    val url = "https://127.0.0.1:$port/"
                    assertEquals(HttpProtocolVersion.HTTP_1_1, client.get(url).also { assertEquals("ok", it.bodyAsText()) }.version)
                    assertEquals(1, h1.pool.idleCount, "the first request's connection is idle in the pool")
                    val data = HttpRequestBuilder().apply { url(url) }.build()
                    try {
                        coroutineScope {
                            var caller: Job? = null
                            h1.obtainBudgetForTest = { caller!!.cancel() }
                            caller =
                                launch(start = CoroutineStart.LAZY) {
                                    h1.open(data)
                                    error("the caller is cancelled before it gets the connection")
                                }
                            caller.start()
                            caller.join()
                        }
                    } finally {
                        h1.obtainBudgetForTest = null
                    }
                    assertEquals(1, h1.pool.liveCount, "one connection")
                    assertEquals(1, h1.pool.idleCount, "the connection the cancelled caller took is idle in the pool again")
                    assertEquals("ok", client.get(url).bodyAsText()) // and serves the next request
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A QUIC attempt whose connect returned as its caller is cancelled (the race lost, the connect timeout) closes the
     * connection it made: the attempt's context ends cancelled, nobody receives the connection, and it stayed open until
     * the engine closed.
     */
    @Test fun negative_aQuicConnectionMadeAsItsAttemptIsCancelledIsClosed() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    val h3 = (client.engine as KuicksilverEngine).h3
                    val made = CompletableDeferred<io.kuicksilver.http3.Http3Connection>()
                    h3.attemptConnectedForTest = { c ->
                        made.complete(c)
                        kotlinx.coroutines.awaitCancellation() // the attempt is cancelled before its context ends
                    }
                    val conn =
                        try {
                            coroutineScope {
                                val call = launch { client.get("https://127.0.0.1:$port/") }
                                val c = made.await()
                                call.cancel()
                                call.join()
                                c
                            }
                        } finally {
                            h3.attemptConnectedForTest = null
                        }
                    withTimeout(10.seconds) { conn.quic.closed.await() }
                    assertTrue(h3.connectionsForTest().none { it === conn }, "the connection is not in the pool")
                    assertEquals("ok", client.get("https://127.0.0.1:$port/").bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    private companion object {
        /** Rounds of [negative_connectionWhoseTransportEndedIsNotReused]: the window it probes is a few dispatches long. */
        const val ROUNDS = 30

        /** Rounds of [negative_connectionWhoseTransportEndsBeforeItIsCountedIsNotUsed]: each one probes the window. */
        const val HELD_ROUNDS = 5
    }
}
