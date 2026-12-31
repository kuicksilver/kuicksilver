// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.client.h3.QuicPath
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class ClientAltSvcTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Where the RTTs these tests remember were measured. */
    private val loopbackPath =
        io.kuicksilver.ktor.network
            .TcpAddress(byteArrayOf(127, 0, 0, 1), 443)
            .let { QuicPath(it, it.withPort(0)) }

    @Test fun autoUpgradesToH3AfterAltSvc() =
        h3Test {
            val (server, port) = testServer { routing { get("/") { call.respondText("used=${call.request.headers["Alt-Used"]}") } } }
            try {
                testClient(Http3Discovery.Auto).use { c ->
                    val first = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, first.version)
                    assertEquals("used=null", first.bodyAsText())
                    // the second request races HTTP/3 against the pooled HTTP/1.1 connection (no head start on a network where QUIC
                    // was not seen working yet): HTTP/1.1 wins on loopback, the QUIC connection set up meanwhile serves the next ones
                    c.get("https://127.0.0.1:$port/").bodyAsText()
                    val engine = c.engine as KuicksilverEngine
                    kotlinx.coroutines.withTimeout(5.seconds) {
                        while (!engine.hasH3Connection(io.ktor.http.Url("https://127.0.0.1:$port/"))) kotlinx.coroutines.delay(20)
                    }
                    val third = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_3_0, third.version)
                    assertEquals("used=127.0.0.1:$port", third.bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A request cancelled while its Alt-Svc write waits behind another still gets the write done (it is not lost with the caller). */
    @Test fun deferredAltSvcWriteSurvivesCancellation() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { enabled = false } }) {
                    routing {
                        get("/") {
                            call.response.header("Alt-Svc", "h3=\":${call.request.local.localPort}\"")
                            call.respondText("h1")
                        }
                    }
                }
            val path = kotlinx.io.files.Path(kotlinx.io.files.SystemTemporaryDirectory, "altsvc-${kotlin.random.Random.nextLong()}.tsv")
            try {
                val store = FileAltSvcStore(path)
                val origin = "https://127.0.0.1:$port"
                testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = store } }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    engine.altSvcWriteLock.lock() // the next write waits here
                    val request = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Default).launch { c.get("$origin/") }
                    kotlinx.coroutines.withTimeout(5.seconds) {
                        while (engine.altSvcSnapshot(io.ktor.http.Url("$origin/")).isEmpty()) kotlinx.coroutines.delay(10)
                    }
                    request.cancel()
                    request.join()
                    engine.altSvcWriteLock.unlock()
                    kotlinx.coroutines.withTimeout(5.seconds) {
                        while (FileAltSvcStore(path).get(origin).isEmpty()) kotlinx.coroutines.delay(10)
                    }
                }
            } finally {
                server.stop(100, 500)
                kotlinx.io.files.SystemFileSystem
                    .delete(path, mustExist = false)
            }
        }

    /**
     * On a network change the engine forgets the alternatives without `persist=1` by default (RFC 7838 section 2.2:
     * "clients SHOULD remove from cache all alternative services that lack the persist flag"); before, it did so only
     * with `expert { clearAltSvcOnNetworkChange = true }`. A persistent one stays, and `false` still keeps both.
     */
    @Test fun networkChangeForgetsNonPersistentAlternativesByDefault() =
        clientTest {
            val (server, port) =
                testServer(configure = { http3 { enabled = false } }) {
                    routing {
                        get("/") {
                            // only the first response of each client advertises alternatives: that request says so itself
                            if (call.request.headers["X-Advertise"] == "yes") {
                                call.response.header("Alt-Svc", TWO_ALTERNATIVES)
                            }
                            call.respondText("h1")
                        }
                    }
                }
            try {
                val origin = io.ktor.http.Url("https://127.0.0.1:$port/")
                for (clear in listOf(null, false)) {
                    var network = "a"
                    // Auto: the client records Alt-Svc (nothing listens for QUIC there, so requests go on over HTTP/1.1)
                    testClient(
                        Http3Discovery.Auto,
                        engine = {
                            http3 {
                                if (clear != null) expert { clearAltSvcOnNetworkChange = clear }
                            }
                            network { networkId = { network } }
                        },
                    ).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        c.get(origin) { header("X-Advertise", "yes") }.bodyAsText()
                        assertEquals(2, engine.altSvcSnapshot(origin).size)
                        network = "b"
                        c.get(origin) { header("X-Advertise", "no") }.bodyAsText()
                        val left = engine.altSvcSnapshot(origin)
                        if (clear == null) assertEquals(listOf(PERSISTENT_PORT), left.map { it.port }) else assertEquals(2, left.size)
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The per-origin RTT memory is bounded like the Alt-Svc cache (threat-model 3.18). */
    @Test fun srttMapBounded() =
        clientTest {
            testClient(Http3Discovery.Auto).use { c ->
                val engine = c.engine as KuicksilverEngine
                repeat(AltSvcCache.MAX_ORIGINS + 50) { engine.rtts.remember("https://o$it.test:443", 10.milliseconds, loopbackPath) }
                assertEquals(AltSvcCache.MAX_ORIGINS, engine.rtts.size)
            }
        }

    @Test fun plainHttpAltSvcIgnored() =
        clientTest {
            val (server, port) =
                testServer(plain = true) {
                    routing {
                        get("/") {
                            call.response.header("Alt-Svc", "h3=\":8443\"")
                            call.respondText("plain")
                        }
                    }
                }
            try {
                val store = InMemoryAltSvcStore()
                testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = store } }).use { c ->
                    c.get("http://127.0.0.1:$port/").bodyAsText()
                    assertTrue(store.get("http://127.0.0.1:$port").isEmpty() && store.get("https://127.0.0.1:$port").isEmpty())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 7838 section 3: an `Alt-Svc: clear` over HTTP/1.1 removes a cached alternative even while one is cached and failing. */
    @Test fun clearOverH1RemovesCachedAlternative() =
        clientTest {
            var calls = 0
            val (server, port) =
                testServer(configure = { http3 { enabled = false } }) {
                    routing {
                        get("/") {
                            calls++
                            call.response.header(
                                "Alt-Svc",
                                if (calls ==
                                    1
                                ) {
                                    "h3=\":${call.request.local.localPort}\""
                                } else {
                                    "clear"
                                },
                            )
                            call.respondText("h1")
                        }
                    }
                }
            try {
                val store = InMemoryAltSvcStore()
                val origin = "https://127.0.0.1:$port"
                testClient(Http3Discovery.Auto, engine = {
                    http3 { altSvcStore = store }
                    quicHandshakeTimeoutForTest = kotlin.time.Duration.parse("500ms")
                }).use { c ->
                    assertEquals("h1", c.get("$origin/").bodyAsText())
                    assertTrue(store.get(origin).isNotEmpty(), "the alternative was learned")
                    val second = c.get("$origin/")
                    // the UDP side answers nothing: HTTP/1.1 served it, and that response said `clear`
                    assertEquals(HttpProtocolVersion.HTTP_1_1, second.version)
                    assertTrue(store.get(origin).isEmpty(), "clear over HTTP/1.1 removed the alternative: ${store.get(origin)}")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 7838 section 6 removes an alternative only for a 421 from that alternative: a 421 from the origin itself over
     * HTTP/1.1 (RFC 9110 section 15.5.20, a response that is not authoritative for the origin) leaves the cache unchanged.
     */
    @Test fun misdirectedOverH1KeepsCachedAlternative() =
        clientTest {
            var calls = 0
            val (server, port) =
                testServer(configure = { http3 { enabled = false } }) {
                    routing {
                        get("/") {
                            calls++
                            if (calls == 1) {
                                call.response.header("Alt-Svc", "h3=\":${call.request.local.localPort}\"")
                                call.respondText("h1")
                            } else {
                                call.response.header("Alt-Svc", "clear")
                                call.respondText("elsewhere", status = HttpStatusCode.fromValue(421))
                            }
                        }
                    }
                }
            try {
                val store = InMemoryAltSvcStore()
                val origin = "https://127.0.0.1:$port"
                testClient(Http3Discovery.Auto, engine = {
                    http3 { altSvcStore = store }
                    quicHandshakeTimeoutForTest = kotlin.time.Duration.parse("500ms")
                }).use { c ->
                    assertEquals("h1", c.get("$origin/").bodyAsText())
                    val learned = store.get(origin)
                    assertTrue(learned.isNotEmpty(), "the alternative was learned")
                    val second = c.get("$origin/")
                    assertEquals(HttpProtocolVersion.HTTP_1_1, second.version)
                    assertEquals(421, second.status.value)
                    assertEquals(learned, store.get(origin), "a 421 from the origin left the alternative cached")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 7838 section 2.4: a client "SHOULD use that alternative service for all requests to the associated origin as soon as
     * it is available, provided the alternative service information is fresh", and after a failure "MAY fall back to using
     * the origin or another alternative service". A broken mark on the first cached alternative sends the request to the
     * next fresh one that is not broken; before, it went straight to TCP although a second alternative was cached.
     */
    @Test fun negative_brokenFirstAlternativeUsesTheNextOne() =
        h3Test {
            val (server, port) = testServer(configure = { http3 { altSvc = false } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val origin = "https://127.0.0.1:$port"
                val far =
                    io.ktor.util.date
                        .getTimeMillis() + 3_600_000
                val store = InMemoryAltSvcStore()
                store.put(origin, listOf(AltSvcEntry("h3", null, 1, far, false), AltSvcEntry("h3", null, port, far, false)))
                testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = store } }).use { c ->
                    (c.engine as KuicksilverEngine).brokenAltSvc.markBroken(origin, "127.0.0.1:1")
                    val d = c.get("$origin/").kuicksilverDiagnostics!!
                    assertEquals("127.0.0.1:$port", d.alternative, "$d")
                    assertEquals(null, d.brokenSince, "$d")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 7838 section 9.4: "In a user agent, any alternative service information MUST be removed when origin-specific data
     * is cleared (typically, when cookies [RFC6265] are cleared)." `clearAlternativeServices(origin)` forgets that origin's
     * alternatives (in the store, on disk too), its broken marks and its RTT; without an origin, everything. Before, there
     * was no supported way: the store was mutated under the engine's lock only.
     */
    @Test fun negative_clearAlternativeServicesRemovesOriginData() =
        clientTest {
            val (server, port) =
                testServer(configure = { http3 { enabled = false } }) {
                    routing {
                        get("/") {
                            call.response.header("Alt-Svc", "h3=\":${call.request.local.localPort}\"; persist=1")
                            call.respondText("h1")
                        }
                    }
                }
            val path = kotlinx.io.files.Path(kotlinx.io.files.SystemTemporaryDirectory, "altsvc-${kotlin.random.Random.nextLong()}.tsv")
            try {
                val origin = "https://127.0.0.1:$port"
                val other = "https://other.example:443"
                val store = FileAltSvcStore(path)
                store.put(
                    other,
                    listOf(
                        AltSvcEntry(
                            "h3",
                            null,
                            443,
                            io.ktor.util.date
                                .getTimeMillis() + 60_000,
                            true,
                        ),
                    ),
                )
                testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = store } }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    c.get("$origin/").bodyAsText()
                    assertEquals(listOf(port), engine.altSvcSnapshot(io.ktor.http.Url("$origin/")).map { it.port })
                    engine.brokenAltSvc.markBroken(origin, "127.0.0.1:$port")
                    engine.brokenAltSvc.markBroken(other, "other.example:443")
                    engine.rtts.remember(origin, 10.milliseconds, loopbackPath)
                    engine.rtts.remember(other, 10.milliseconds, loopbackPath)

                    assertTrue(c.clearAlternativeServices(io.ktor.http.Url("$origin/")))
                    assertTrue(engine.altSvcSnapshot(io.ktor.http.Url("$origin/")).isEmpty())
                    assertTrue(FileAltSvcStore(path).get(origin).isEmpty(), "removed on disk too")
                    assertEquals(1, FileAltSvcStore(path).get(other).size, "another origin is kept")
                    assertEquals(null, engine.brokenAltSvc.brokenReason(origin, "127.0.0.1:$port"))
                    assertTrue(engine.brokenAltSvc.brokenReason(other, "other.example:443") != null)
                    assertEquals(1, engine.rtts.size)

                    assertTrue(c.clearAlternativeServices(), "complete with a FileAltSvcStore")
                    assertTrue(FileAltSvcStore(path).get(other).isEmpty(), "everything removed on disk")
                    assertTrue(store.get(other).isEmpty())
                    assertEquals(0, engine.brokenAltSvc.size)
                    assertEquals(0, engine.rtts.size)
                }
            } finally {
                server.stop(100, 500)
                kotlinx.io.files.SystemFileSystem
                    .delete(path, mustExist = false)
            }
        }

    /**
     * `clearAlternativeServices` answers for the store's file too: false while the file could not be written and so still
     * holds what was to be cleared (RFC 7838 section 9.4), true once a later call wrote it, also when the client itself had
     * forgotten everything by then.
     */
    @Test fun negative_clearAlternativeServicesSaysWhenTheFileKeptThem() =
        clientTest {
            val path = kotlinx.io.files.Path(kotlinx.io.files.SystemTemporaryDirectory, "altsvc-${kotlin.random.Random.nextLong()}.tsv")
            try {
                val url = io.ktor.http.Url("https://a.example/")
                val far =
                    io.ktor.util.date
                        .getTimeMillis() + 60_000
                val store = FileAltSvcStore(path)
                store.warn = {}
                val warnings = kotlin.concurrent.atomics.AtomicReference(emptyList<String>())
                testClient(Http3Discovery.Auto, engine = {
                    http3 { altSvcStore = store }
                    observability {
                        logger =
                            object : io.kuicksilver.quic.KuicksilverLogger {
                                override fun isEnabled(level: io.kuicksilver.quic.LogLevel) = level >= io.kuicksilver.quic.LogLevel.Warn

                                override fun log(
                                    level: io.kuicksilver.quic.LogLevel,
                                    message: String,
                                    cause: Throwable?,
                                ) = warnings.store(warnings.load() + message)
                            }
                    }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val move = store.atomicMove
                    for (target in listOf(url, null)) {
                        store.put("https://a.example:443", listOf(AltSvcEntry("h3", null, 443, far, true)))
                        store.takePendingWrite()!!()
                        store.atomicMove = { _, _ -> throw kotlinx.io.IOException("no space") }
                        val before = warnings.load().size
                        assertEquals(false, c.clearAlternativeServices(target), "$target: the file could not be written")
                        assertTrue(engine.altSvcSnapshot(url).isEmpty())
                        assertEquals(1, FileAltSvcStore(path).get("https://a.example:443").size)
                        assertTrue("could not be written" in warnings.load().drop(before).single(), "${warnings.load()}")
                        store.atomicMove = move
                        assertTrue(c.clearAlternativeServices(target), "$target: written")
                        assertTrue(FileAltSvcStore(path).get("https://a.example:443").isEmpty(), "$target")
                    }
                }
            } finally {
                kotlinx.io.files.SystemFileSystem
                    .delete(path, mustExist = false)
            }
        }

    /** A server whose first response to each client advertises one alternative without `persist` and one with it. */
    private suspend fun advertisingOnce() =
        testServer(configure = { http3 { enabled = false } }) {
            var served = 0
            routing {
                get("/") {
                    if (served++ == 0) {
                        call.response.header("Alt-Svc", TWO_ALTERNATIVES)
                    }
                    call.respondText("h1")
                }
            }
        }

    /**
     * RFC 7838 section 2.2: "clients SHOULD remove from cache all alternative services that lack the "persist" flag with the
     * value "1" when they detect such a change, when information about network state is available"; section 3.1: "By
     * default, cached alternative services will be cleared when the client detects a network change." A [FileAltSvcStore]
     * keeps the network its alternatives were learned on: an engine started on another network forgets the non-persistent
     * ones at its first request, one on the same network keeps them. Before, every reloaded entry was used until `ma`.
     */
    @Test fun negative_networkChangeAcrossRestartForgetsNonPersistent() =
        clientTest {
            val (server, port) = advertisingOnce()
            val path = kotlinx.io.files.Path(kotlinx.io.files.SystemTemporaryDirectory, "altsvc-${kotlin.random.Random.nextLong()}.tsv")
            try {
                val url = io.ktor.http.Url("https://127.0.0.1:$port/")

                fun client(network: String) =
                    testClient(Http3Discovery.Auto, engine = {
                        http3 {
                            altSvcStore = FileAltSvcStore(path)
                        }
                        network { networkId = { network } }
                    })
                client("wifi").use { c ->
                    c.get(url).bodyAsText()
                    assertEquals(2, (c.engine as KuicksilverEngine).altSvcSnapshot(url).size)
                }
                client("wifi").use { c ->
                    c.get(url).bodyAsText()
                    assertEquals(2, (c.engine as KuicksilverEngine).altSvcSnapshot(url).size, "same network: both kept")
                }
                client("cellular").use { c ->
                    c.get(url).bodyAsText()
                    assertEquals(listOf(PERSISTENT_PORT), (c.engine as KuicksilverEngine).altSvcSnapshot(url).map { it.port })
                }
                assertEquals(listOf(PERSISTENT_PORT), FileAltSvcStore(path).get("https://127.0.0.1:$port").map { it.port })
            } finally {
                server.stop(100, 500)
                kotlinx.io.files.SystemFileSystem
                    .delete(path, mustExist = false)
            }
        }

    /**
     * With `http3 { migration }` the engine has information about network state (RFC 7838 section 2.2): when `networkId` is
     * not set, the hook's own source of networks is the network, and a change forgets the non-persistent alternatives (and
     * broken marks) as a `networkId` change does. Before, a migration reached nothing but the connections.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_connectionMigrationNetworkChangeForgetsNonPersistent() =
        clientTest {
            val (server, port) = advertisingOnce()
            try {
                val url = io.ktor.http.Url("https://127.0.0.1:$port/")
                val networks = kotlinx.coroutines.flow.MutableStateFlow<Any?>("wifi")
                val migration =
                    object : Http3ConnectionMigration {
                        override fun start(
                            connection: io.kuicksilver.quic.QuicConnection,
                            scope: kotlinx.coroutines.CoroutineScope,
                        ) = error("no HTTP/3 connection in this test")

                        override val networks = networks
                    }
                testClient(Http3Discovery.Auto, engine = { http3 { this.migration = migration } }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    engine.followedNetworkUpdates.first { it >= 1 }
                    c.get(url).bodyAsText()
                    assertEquals(2, engine.altSvcSnapshot(url).size)
                    engine.brokenAltSvc.markBroken("https://127.0.0.1:$port", "127.0.0.1:$port")
                    networks.value = "cellular"
                    engine.followedNetworkUpdates.first { it >= 2 }
                    assertEquals(listOf(PERSISTENT_PORT), engine.altSvcSnapshot(url).map { it.port })
                    assertEquals(null, engine.brokenAltSvc.brokenReason("https://127.0.0.1:$port", "127.0.0.1:$port"))
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The engine's cleanup waits for the network follower's clears (not cancellable, they touch the HTTP/3 sessions) before
     * it closes the HTTP/3 connections, so no clear runs into a pool being closed. (The macosArm64 crash that showed the
     * follower came from the order of initialization: the follower read the check's lock before its initializer ran.)
     */
    @Test
    fun negative_theCleanupWaitsForTheNetworkFollowersClears() =
        clientTest {
            val networks = kotlinx.coroutines.flow.MutableStateFlow<Any?>("wifi")
            val migration =
                object : Http3ConnectionMigration {
                    override fun start(
                        connection: io.kuicksilver.quic.QuicConnection,
                        scope: kotlinx.coroutines.CoroutineScope,
                    ) = error("no HTTP/3 connection in this test")

                    override val networks = networks
                }
            val c = testClient(Http3Discovery.Auto, engine = { http3 { this.migration = migration } })
            val engine = c.engine as KuicksilverEngine
            engine.followedNetworkUpdates.first { it >= 1 }
            val entered = kotlinx.coroutines.CompletableDeferred<Unit>()
            val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
            engine.networkClearsForTest = {
                entered.complete(Unit)
                gate.await()
            }
            networks.value = "cellular"
            kotlinx.coroutines.withTimeout(10.seconds) { entered.await() }
            c.close()
            assertEquals(null, kotlinx.coroutines.withTimeoutOrNull(300.milliseconds) { engine.cleanup.join() }, "waits for the clears")
            gate.complete(Unit)
            kotlinx.coroutines.withTimeout(10.seconds) { engine.cleanup.join() }
        }

    /**
     * A network source that ignores cancellation (here it waits, not cancellable, after its first value) holds no client
     * close: the cleanup waits for the follower a bounded time, warns, and goes on. Before, it waited for ever.
     */
    @Test
    fun negative_aSourceThatIgnoresCancellationHoldsNoClose() =
        clientTest {
            val release = kotlinx.coroutines.CompletableDeferred<Unit>()
            val networks =
                kotlinx.coroutines.flow.flow<Any?> {
                    emit("wifi")
                    kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { release.await() }
                }
            val migration =
                object : Http3ConnectionMigration {
                    override fun start(
                        connection: io.kuicksilver.quic.QuicConnection,
                        scope: kotlinx.coroutines.CoroutineScope,
                    ) = error("no HTTP/3 connection in this test")

                    override val networks = networks
                }
            val warned = kotlin.concurrent.atomics.AtomicReference("")
            val log =
                object : io.kuicksilver.quic.KuicksilverLogger {
                    override fun isEnabled(level: io.kuicksilver.quic.LogLevel) = level >= io.kuicksilver.quic.LogLevel.Warn

                    override fun log(
                        level: io.kuicksilver.quic.LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        if ("network source" in message) warned.store(message)
                    }
                }
            try {
                val c =
                    testClient(Http3Discovery.Auto, engine = {
                        http3 { this.migration = migration }
                        observability { logger = log }
                    })
                val engine = c.engine as KuicksilverEngine
                engine.followedNetworkUpdates.first { it >= 1 }
                c.close()
                kotlinx.coroutines.withTimeout(20.seconds) { engine.cleanup.join() }
                assertTrue("did not end" in warned.load(), warned.load())
            } finally {
                release.complete(Unit)
            }
        }

    /**
     * RFC 7838 section 4: "Receiving an ALTSVC frame is semantically equivalent to receiving an Alt-Svc header field." A
     * server that follows section 3 ("When using HTTP/2 ([RFC7540]), servers SHOULD instead send an ALTSVC frame") sends
     * the frame (the Kuicksilver server the field too): the client learns the alternative from the frame. Before, the frame
     * was skipped as unknown and nothing was learned from it.
     */
    @Test fun negative_altSvcFrameOverH2IsLearned() =
        h3Test {
            val (server, port) = testServer(configure = { http2 { enabled = true } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val url = io.ktor.http.Url("https://127.0.0.1:$port/")
                testClient(Http3Discovery.Auto).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val r = c.get(url)
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    engine.altSvcFramesApplied.first { it >= 1 }
                    assertEquals(listOf(port), engine.altSvcSnapshot(url).map { it.port })
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * ALTSVC frames are learned by one coroutine, the last frame of an origin winning: an `h3` followed by a `clear` ends
     * cleared, whatever the scheduling, and a flood waits as at most one value per origin (bounded by the origins kept),
     * not as a coroutine per frame. Before, every frame launched its own coroutine, unbounded and in no order. For the
     * bound the learner is held in the store, so that it takes nothing of the flood.
     */
    @Test fun negative_altSvcFramesLearnedInOrderAndBounded() =
        clientTest {
            val held = "https://held.example"
            val learning = kotlinx.coroutines.CompletableDeferred<Unit>()
            val learn = kotlinx.coroutines.CompletableDeferred<Unit>()
            val kept = InMemoryAltSvcStore()
            val store =
                object : AltSvcStore by kept {
                    override fun put(
                        origin: String,
                        entries: List<AltSvcEntry>,
                    ) {
                        if (origin.startsWith(held)) {
                            learning.complete(Unit)
                            kotlinx.coroutines.runBlocking { learn.await() }
                        }
                        kept.put(origin, entries)
                    }
                }
            testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = store } }).use { c ->
                val engine = c.engine as KuicksilverEngine
                val url = io.ktor.http.Url("https://example.com/")
                repeat(5_000) {
                    engine.onAltSvcFrame(url, "h3=\":443\"")
                    engine.onAltSvcFrame(url, "clear")
                    assertTrue(engine.altSvcFramesWaiting <= 1, "one value per origin waits")
                }
                engine.altSvcFramesApplied.first { it >= engine.altSvcFramesReceived }
                assertTrue(engine.altSvcSnapshot(url).isEmpty(), "the last frame, clear, holds")
                engine.onAltSvcFrame(url, "h3=\":443\"")
                engine.altSvcFramesApplied.first { it >= engine.altSvcFramesReceived }
                assertEquals(listOf(443), engine.altSvcSnapshot(url).map { it.port })
                try {
                    engine.onAltSvcFrame(io.ktor.http.Url("$held/"), "h3=\":443\"")
                    kotlinx.coroutines.withTimeout(20.seconds) { learning.await() }
                    repeat(AltSvcCache.MAX_ORIGINS + 500) { engine.onAltSvcFrame(io.ktor.http.Url("https://o$it.example/"), "clear") }
                    assertEquals(AltSvcCache.MAX_ORIGINS, engine.altSvcFramesWaiting, "one value for each of the last origins waits")
                } finally {
                    learn.complete(Unit)
                }
                engine.altSvcFramesApplied.first { it >= engine.altSvcFramesReceived }
            }
        }

    /** A hook whose [networks] are the engine's network (no `networkId`); it never migrates (no HTTP/3 here). */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun following(networks: kotlinx.coroutines.flow.Flow<Any?>) =
        object : Http3ConnectionMigration {
            override fun start(
                connection: io.kuicksilver.quic.QuicConnection,
                scope: kotlinx.coroutines.CoroutineScope,
            ) = error("no HTTP/3 connection in this test")

            override val networks = networks
        }

    /**
     * A followed network has no identity that survives a restart (an Android network handle is a number the system reuses
     * after a reboot, an Apple path key names an interface, not the network behind it): it is never stored, and at its
     * first value the engine takes the network as changed (RFC 7838 section 2.2), so alternatives without `persist=1`
     * reloaded from a store are dropped even when the source reports the same text as before.
     */
    @Test fun negative_followedNetworkIsNotTrustedAcrossRestarts() =
        clientTest {
            val path = kotlinx.io.files.Path(kotlinx.io.files.SystemTemporaryDirectory, "altsvc-${kotlin.random.Random.nextLong()}.tsv")
            try {
                val origin = "https://example.com:443"
                val far =
                    io.ktor.util.date
                        .getTimeMillis() + 3_600_000
                FileAltSvcStore(path).put(origin, listOf(AltSvcEntry("h3", null, 443, far, false), AltSvcEntry("h3", null, 444, far, true)))
                val store = FileAltSvcStore(path)
                testClient(Http3Discovery.Auto, engine = {
                    http3 {
                        altSvcStore = store
                        migration = following(kotlinx.coroutines.flow.MutableStateFlow<Any?>("100"))
                    }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    engine.followedNetworkUpdates.first { it >= 1 }
                    assertEquals(listOf(444), engine.altSvcSnapshot(io.ktor.http.Url("$origin/")).map { it.port })
                }
                assertEquals(null, FileAltSvcStore(path).networkId, "a followed network is not stored")
            } finally {
                kotlinx.io.files.SystemFileSystem
                    .delete(path, mustExist = false)
            }
        }

    /**
     * A store that throws while a network change is applied (an application's own `AltSvcStore`) loses that change, not the
     * following of the network: the next change still reaches the store. Before, the exception ended the follower for good.
     */
    @Test fun negative_failingStoreDoesNotStopNetworkFollowing() =
        clientTest {
            var calls = 0
            val inner = InMemoryAltSvcStore()
            val store =
                object : AltSvcStore by inner {
                    override fun clearNonPersistent() {
                        if (++calls == 1) throw IllegalStateException("database locked")
                        inner.clearNonPersistent()
                    }
                }
            val networks = kotlinx.coroutines.flow.MutableStateFlow<Any?>("wifi")
            testClient(Http3Discovery.Auto, engine = {
                http3 {
                    altSvcStore = store
                    migration = following(networks)
                }
            }).use { c ->
                val engine = c.engine as KuicksilverEngine
                engine.followedNetworkUpdates.first { it >= 1 }
                assertEquals(1, calls)
                networks.value = "cellular"
                engine.followedNetworkUpdates.first { it >= 2 }
                assertEquals(2, calls, "the next change was applied")
            }
        }

    /**
     * Pins the wiring: the engine's broken marks read the boot clock (never stepped, sleep counted), so no wall clock step
     * ends one early and a device asleep does not stretch it. Before 0.3.0 final the engine gave them a monotonic clock from
     * its start plus the wall clock, ending on whichever passed first.
     */
    @Test fun negative_theEnginesBrokenMarksRunOnTheBootClock() =
        clientTest {
            testClient(Http3Discovery.Auto).use { c ->
                val clock = (c.engine as KuicksilverEngine).brokenAltSvc.clock
                val before = bootTimeMillis()
                val read = clock()
                val after = bootTimeMillis()
                assertTrue(read in before..after, "$read in $before..$after")
            }
        }

    /**
     * A followed source that says nothing (an Android device that starts offline, a flow without replay) delays requests
     * only until one deadline after the client was created, not each of them by the full wait: once it has passed, no
     * request waits.
     */
    @Test fun negative_silentNetworkSourceDelaysNoRequestPastTheDeadline() =
        clientTest {
            val (server, port) = advertisingOnce()
            try {
                val url = io.ktor.http.Url("https://127.0.0.1:$port/")
                testClient(Http3Discovery.Auto, engine = {
                    http3 { migration = following(kotlinx.coroutines.flow.flow { kotlinx.coroutines.awaitCancellation() }) }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    c.get(url).bodyAsText()
                    assertTrue(engine.firstNetworkWaits.load() <= 1)
                    engine.firstNetworkDeadline =
                        kotlin.time.TimeSource.Monotonic
                            .markNow() // passed
                    val before = engine.firstNetworkWaits.load()
                    repeat(3) { c.get(url).bodyAsText() }
                    assertEquals(before, engine.firstNetworkWaits.load(), "no request waits after the deadline")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An application's `AltSvcStore` that throws while a call reads or learns alternatives fails no call: the answer the
     * server gave is the call's (a POST was processed, and must not look failed to a caller that would send it again), one
     * that cannot be read counts as without an alternative, and the log says so at most once per 5 minutes.
     */
    @Test fun negative_failingStoreFailsNoCall() =
        clientTest {
            var header = ""
            var posts = 0
            val (server, port) =
                testServer(configure = { http3 { enabled = false } }) {
                    routing {
                        post("/") {
                            posts++
                            call.response.header("Alt-Svc", header)
                            call.respondText("ok")
                        }
                    }
                }
            try {
                val url = "https://127.0.0.1:$port/"
                for (failing in listOf("get", "put", "remove")) {
                    header = if (failing == "remove") "clear" else "h3=\":$port\""
                    val inner = InMemoryAltSvcStore()

                    fun use(member: String) {
                        if (member == failing) throw IllegalStateException("database locked")
                    }
                    val store =
                        object : AltSvcStore by inner {
                            override fun get(origin: String): List<AltSvcEntry> {
                                use("get")
                                return inner.get(origin)
                            }

                            override fun put(
                                origin: String,
                                entries: List<AltSvcEntry>,
                            ) {
                                use("put")
                                inner.put(origin, entries)
                            }

                            override fun remove(origin: String) {
                                use("remove")
                                inner.remove(origin)
                            }
                        }
                    val warned = kotlin.concurrent.atomics.AtomicReference(emptyList<String>())
                    val log =
                        object : io.kuicksilver.quic.KuicksilverLogger {
                            override fun isEnabled(level: io.kuicksilver.quic.LogLevel) = level >= io.kuicksilver.quic.LogLevel.Warn

                            override fun log(
                                level: io.kuicksilver.quic.LogLevel,
                                message: String,
                                cause: Throwable?,
                            ) = warned.store(warned.load() + "$message ($cause)")
                        }
                    posts = 0
                    testClient(Http3Discovery.Auto, engine = {
                        http3 { altSvcStore = store }
                        observability { logger = log }
                    }).use { c ->
                        repeat(2) {
                            val r = c.post(url) { setBody("x") }
                            assertEquals("ok", r.bodyAsText(), failing)
                            val reason = if (failing == "get") ProtocolReason.AltSvcStoreFailed else ProtocolReason.NoAlternative
                            assertEquals(reason, r.kuicksilverDiagnostics?.reason, failing)
                        }
                    }
                    assertEquals(2, posts, failing)
                    assertTrue("database locked" in warned.load().single(), "$failing: ${warned.load()}")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A store that throws while an ALTSVC frame is learned (an application's own `AltSvcStore`) loses that frame only: the
     * other frames of the batch and later ones are still learned. Before, the exception ended the one learner and left it
     * marked running, so no ALTSVC frame was learned again.
     */
    @Test fun negative_failingStoreDoesNotSilenceAltSvcFrames() =
        clientTest {
            val inner = InMemoryAltSvcStore()
            val store =
                object : AltSvcStore by inner {
                    override fun put(
                        origin: String,
                        entries: List<AltSvcEntry>,
                    ) {
                        if ("bad" in origin) throw IllegalStateException("database locked")
                        inner.put(origin, entries)
                    }
                }
            testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = store } }).use { c ->
                val engine = c.engine as KuicksilverEngine
                engine.onAltSvcFrame(io.ktor.http.Url("https://bad.example/"), "h3=\":443\"")
                engine.altSvcFramesApplied.first { it >= engine.altSvcFramesReceived }
                val good = io.ktor.http.Url("https://good.example/")
                engine.onAltSvcFrame(good, "h3=\":443\"")
                engine.altSvcFramesApplied.first { it >= engine.altSvcFramesReceived }
                assertEquals(listOf(443), engine.altSvcSnapshot(good).map { it.port })
            }
        }

    /**
     * RFC 7838 section 5 and RFC 4007 section 6: `Alt-Used` names the alternative as uri-host [":" port], never with the
     * origin's IPv6 zone, which means something on this node only. A cached alternative on the origin's own zoned address
     * goes in the race with `[fe80::1]:<port>`, and the `altSvcUsed` event says the same.
     */
    @Test fun negative_altUsedOfAZonedOriginCarriesNoZone() =
        clientTest {
            val port = 9
            val url = "https://[fe80::1%25en0]:$port/"
            val store = InMemoryAltSvcStore()
            store.put(AltSvcStore.originOf(io.ktor.http.Url(url)), listOf(AltSvcEntry("h3", null, port, Long.MAX_VALUE, false)))
            val headers = kotlin.concurrent.atomics.AtomicReference<List<Pair<String, String>>?>(null)
            val used = kotlin.concurrent.atomics.AtomicReference<String?>(null)
            val listener =
                object : KuicksilverEventListener() {
                    override fun altSvcUsed(
                        request: io.ktor.client.request.HttpRequestData,
                        alternative: String,
                    ) = used.store(alternative)
                }
            val c =
                testClient(Http3Discovery.Auto, engine = {
                    connectTimeout = 2.seconds
                    http3 { altSvcStore = store }
                    observability { eventListener = listener }
                })
            c.use {
                (c.engine as KuicksilverEngine).racedHeadersForTest = { headers.store(it) }
                runCatching { c.get(url) }
            }
            assertEquals(listOf("alt-used" to "[fe80::1]:$port"), headers.load(), "the Alt-Used of the race")
            assertEquals("[fe80::1]:$port", used.load(), "the altSvcUsed event")
        }

    /**
     * RFC 7838 section 2.2: while the store has not taken the network (its `networkId` setter throws), nothing is learned
     * into it, neither from a response's `Alt-Svc` while the `http3 { allowed }` kill switch is off (which otherwise keeps
     * learning) nor from an ALTSVC frame. Before, both were stored, under the old network's partition.
     */
    @Test fun negative_aStoreThatIsBehindLearnsNothing() =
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
                val url = io.ktor.http.Url("https://127.0.0.1:$port/")
                testClient(Http3Discovery.Auto, engine = {
                    network { networkId = { "wifi" } }
                    http3 {
                        altSvcStore = store
                        allowed = { false }
                    }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    assertEquals("ok", c.get(url).bodyAsText())
                    assertEquals(emptyList(), inner.get(AltSvcStore.originOf(url)), "learned while switched off")
                    val framed = io.ktor.http.Url("https://framed.example/")
                    engine.onAltSvcFrame(framed, "h3=\":443\"")
                    engine.altSvcFramesApplied.first { it >= engine.altSvcFramesReceived }
                    assertEquals(emptyList(), inner.get(AltSvcStore.originOf(framed)), "learned from an ALTSVC frame")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * `clearAlternativeServices()` says when it could not do everything: a store without `clear()` (written before 0.3.0)
     * gets the origins seen during this run removed, and the call answers false so the application can clear the rest.
     */
    @Test fun negative_clearAlternativeServicesReportsAnIncompleteClear() =
        clientTest {
            val inner = InMemoryAltSvcStore()
            val legacy =
                object : AltSvcStore {
                    override fun get(origin: String) = inner.get(origin)

                    override fun put(
                        origin: String,
                        entries: List<AltSvcEntry>,
                    ) = inner.put(origin, entries)

                    override fun remove(origin: String) = inner.remove(origin)

                    override fun clearNonPersistent() = inner.clearNonPersistent()
                }
            testClient(Http3Discovery.Auto, engine = { http3 { altSvcStore = legacy } }).use { c ->
                assertFalse(c.clearAlternativeServices())
                assertTrue(c.clearAlternativeServices(io.ktor.http.Url("https://example.com/")), "one origin is always complete")
            }
        }

    private companion object {
        /**
         * The port of the alternative that persists, and with it two alternatives that nobody serves: ports the system
         * hands to no test. The port after the server's own was another process's QUIC server now and then, which then
         * answered the request in the server's place.
         */
        const val PERSISTENT_PORT = 2
        const val TWO_ALTERNATIVES = "h3=\":1\", h3=\":$PERSISTENT_PORT\"; persist=1"
    }
}
