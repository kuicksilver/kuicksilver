// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http2.runtime.H2ServerStream
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A request beside an open connection of its origin and the origin's HTTPS records: the records say how to set a connection
 * up, so a request that needs none does not wait for them (docs/spec/endpoint-selection.md), and one that needs one after
 * all still does (RFC 9848 section 5.3, RFC 9460 section 3.1).
 */
class ClientOpenConnectionRecordsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Answers the first lookup with [first] (by name), the later ones with [later]. */
    private class Source(
        secure: Boolean = false,
        first: (String) -> List<SvcbRecord> = { emptyList() },
        later: suspend (String) -> List<SvcbRecord>?,
    ) {
        val asked = AtomicInt(0)
        val source = HttpsRecordsForTest(secure) { n -> if (asked.incrementAndFetch() == 1) first(n) else later(n) }
    }

    private fun client(
        source: HttpsRecordSource,
        discovery: Http3Discovery? = null,
        // far from what a test takes: a request that waited for it would not come back
        connectTimeout: Duration = 300.seconds,
        more: KuicksilverEngineConfig.() -> Unit = {},
    ) = testClient(discovery, engine = {
        resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
        this.connectTimeout = connectTimeout
        network { httpsRecords = source }
        more()
    })

    private suspend fun HttpClient.soon(url: String): HttpResponse = withTimeout(30.seconds) { get(url) }

    private fun h3Record(port: Int): (String) -> List<SvcbRecord> =
        { n -> listOf(SvcbRecord(1, "server.test", listOf("h3"), false, port, emptyList(), emptyList(), 300, n)) }

    /** HTTP/1.1, with a plain source and a protected one, whose later answers never come or are failures. */
    @Test fun negative_anOpenHttp11ConnectionDoesNotWaitForTheRecords() =
        clientTest {
            for ((secure, fails) in listOf(false to false, true to false, true to true)) {
                tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                    while (readRequest(input).isNotEmpty()) output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                }) { port ->
                    val s = Source(secure) { if (fails) null else awaitCancellation() }
                    client(s.source).use { c ->
                        val url = "https://server.test:$port/"
                        assertEquals(listOf("c0", "c0", "c0"), List(3) { c.soon(url).bodyAsText() }, "secure=$secure fails=$fails")
                    }
                    assertTrue(s.asked.load() > 1, "the later requests asked too")
                }
            }
        }

    @Test fun negative_anOpenHttp2ConnectionDoesNotWaitForTheRecords() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { i, r -> answer(r, "c$i") }) { port, _ ->
                client(Source { awaitCancellation() }.source).use { c ->
                    val url = "https://server.test:$port/"
                    assertEquals(listOf("c0", "c0", "c0"), List(3) { c.soon(url).bodyAsText() })
                }
            }
        }

    private suspend fun answer(
        r: H2ServerStream,
        text: String,
    ) {
        r.respond(200, listOf("content-type" to "text/plain"))
        r.sendBody(ByteReadChannel(text.encodeToByteArray()))
    }

    /** HTTP/3 to the origin itself, whose first lookup had no records: reused as well, and the later answers are asked for. */
    @Test fun negative_anOpenHttp3ConnectionToTheOriginDoesNotWaitForTheRecords() =
        h3Test {
            for (discovery in listOf(Http3Discovery.Preferred, Http3Discovery.H3Only)) {
                for ((secure, fails) in listOf(false to false, true to false, true to true)) {
                    val (server, port) = echServer(null, Names(), webTransport = true)
                    try {
                        val s = Source(secure) { if (fails) null else awaitCancellation() }
                        client(s.source, discovery, more = { http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } }).use { c ->
                            val url = "https://server.test:$port/"
                            assertEquals(
                                List(3) { HttpProtocolVersion.HTTP_3_0 },
                                List(3) { c.soon(url).version },
                                "$discovery $secure $fails",
                            )
                            assertEquals(1, (c.engine as KuicksilverEngine).h3.connectionsForTest().size)
                            assertTrue(s.asked.load() > 1, "the later requests asked too")
                        }
                    } finally {
                        server.stopSuspend(0, 0)
                    }
                }
            }
        }

    /** HTTP/3 to an endpoint of the records in every mode; they are not asked for at all then. */
    @Test fun negative_anOpenHttp3ConnectionDoesNotWaitForTheRecords() =
        h3Test {
            for (discovery in listOf(Http3Discovery.Auto, Http3Discovery.Preferred, Http3Discovery.H3Only)) {
                for (secure in listOf(false, true)) {
                    val (server, port) =
                        testServer(
                            configure = { http3 { altSvc = false } },
                        ) { routing { get("/") { call.respondText("ok") } } }
                    try {
                        val s = Source(secure, h3Record(port)) { awaitCancellation() }
                        client(s.source, discovery, more = { http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } }).use { c ->
                            val url = "https://server.test:$port/"
                            assertEquals(HttpProtocolVersion.HTTP_3_0, c.soon(url).version)
                            val r = c.soon(url)
                            assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                            assertEquals(ProtocolReason.ExistingConnection, r.kuicksilverDiagnostics?.reason)
                            assertEquals(AlternativeSource.HttpsRecord, r.kuicksilverDiagnostics?.alternativeSource)
                            assertEquals(1, s.asked.load())
                        }
                    } finally {
                        server.stopSuspend(0, 0)
                    }
                }
            }
        }

    /**
     * The open connection turns out closed: the repeat needs a new one, and sets none up before the records are in. They
     * never come from this protected source, so the request is abandoned and the server sees no second connection.
     */
    @Test fun negative_theRepeatAfterAClosedConnectionWaitsForTheRecords() =
        clientTest {
            val accepted = AtomicInt(0)
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                accepted.incrementAndFetch()
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                readRequest(input) // and closes without an answer
            }) { port ->
                client(Source(secure = true) { awaitCancellation() }.source, connectTimeout = 2.seconds).use { c ->
                    val url = "https://server.test:$port/"
                    assertEquals("c0", c.get(url).bodyAsText())
                    val e = assertFailsWith<kotlinx.io.IOException> { c.get(url) }
                    assertTrue("abandoned" in e.message.orEmpty(), "$e")
                }
                assertEquals(1, accepted.load())
            }
        }

    /** The same, with records that come: the repeat goes on by them. */
    @Test fun theRepeatAfterAClosedConnectionGoesOnWithTheRecords() =
        clientTest {
            val repeats = CompletableDeferred<Unit>()
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                readRequest(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                readRequest(input)
            }) { port ->
                val s =
                    Source {
                        repeats.await()
                        emptyList()
                    }
                val events =
                    object : KuicksilverEventListener() {
                        override fun retry(
                            request: HttpRequestData,
                            attempt: Int,
                            cause: Throwable,
                        ) {
                            repeats.complete(Unit)
                        }
                    }
                client(s.source, more = { observability { eventListener = events } }).use { c ->
                    val url = "https://server.test:$port/"
                    assertEquals("c0", c.soon(url).bodyAsText())
                    assertEquals("c1", c.soon(url).bodyAsText())
                }
            }
        }

    /** A server that goes away under HTTP/3: the next request finds no open connection and waits for the records. */
    @Test fun negative_aClosedHttp3ConnectionIsNoWayAroundTheRecords() =
        h3Test {
            val (server, port) = testServer(configure = { http3 { altSvc = false } }) { routing { get("/") { call.respondText("ok") } } }
            var stopped = false
            try {
                val s = Source(secure = true, h3Record(port)) { awaitCancellation() }
                client(s.source, Http3Discovery.H3Only, connectTimeout = 2.seconds).use { c ->
                    val url = "https://server.test:$port/"
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get(url).version)
                    server.stopSuspend(0, 0)
                    stopped = true
                    val e = assertFailsWith<kotlinx.io.IOException> { c.get(url) }
                    assertTrue("abandoned" in e.message.orEmpty(), "$e")
                }
            } finally {
                if (!stopped) server.stopSuspend(0, 0)
            }
        }

    /**
     * The open connection ends after the request, or the session, was sent its way: nothing is set up in its place before the
     * records are in. They never come from this protected source, so the call is abandoned, with no further ClientHello.
     */
    @Test fun negative_aConnectionThatEndsUnderTheRequestIsReplacedOnlyWithTheRecords() =
        h3Test {
            for (records in listOf(true, false)) {
                for (session in listOf(false, true)) {
                    val hellos = Names()
                    val (server, port) = echServer(null, hellos, webTransport = true)
                    try {
                        val s = Source(secure = true, if (records) h3Record(port) else { _ -> emptyList() }) { awaitCancellation() }
                        client(s.source, Http3Discovery.H3Only, connectTimeout = 2.seconds).use { c ->
                            val h3 = (c.engine as KuicksilverEngine).h3
                            val call: suspend () -> Unit =
                                if (session) {
                                    { c.webTransport("https://server.test:$port/wt") }
                                } else {
                                    { c.get("https://server.test:$port/") }
                                }
                            call()
                            val open = h3.connectionsForTest().single()
                            val ended = AtomicInt(0)
                            h3.openTargetForTest = {
                                open.close()
                                open.quic.closed.await()
                                ended.incrementAndFetch()
                            }
                            val case = "records=$records session=$session"
                            val e = assertFailsWith<kotlinx.io.IOException>(case) { call() }
                            assertTrue("abandoned" in e.message.orEmpty(), "$case: $e")
                            assertEquals(1, ended.load(), "$case: it was the way until then")
                        }
                        assertEquals(1, hellos.all().size, "ClientHellos, records=$records session=$session")
                    } finally {
                        server.stopSuspend(0, 0)
                    }
                }
            }
        }

    /** A session the open connection has no room for needs an extra connection, which waits for the records as any new one. */
    @Test fun negative_aSessionBesideAFullConnectionWaitsForTheRecords() =
        h3Test {
            for (records in listOf(true, false)) {
                val hellos = Names()
                val (server, port) = echServer(null, hellos, webTransport = true)
                try {
                    val s = Source(secure = true, if (records) h3Record(port) else { _ -> emptyList() }) { awaitCancellation() }
                    client(s.source, Http3Discovery.H3Only, connectTimeout = 2.seconds, more = {
                        http3 { webTransport { maxSessionsPerConnection = 1 } }
                    }).use { c ->
                        val first = c.webTransport("https://server.test:$port/wt")
                        val ways = AtomicInt(0)
                        (c.engine as KuicksilverEngine).h3.openTargetForTest = { ways.incrementAndFetch() }
                        val e = assertFailsWith<kotlinx.io.IOException> { c.webTransport("https://server.test:$port/wt") }
                        assertTrue("abandoned" in e.message.orEmpty(), "records=$records: $e")
                        assertEquals(1, ways.load(), "the full connection was tried")
                        first.close()
                    }
                    assertEquals(1, hellos.all().size, "ClientHellos, records=$records")
                } finally {
                    server.stopSuspend(0, 0)
                }
            }
        }

    /**
     * RFC 7838: an open connection to an alternative serves only while the origin names that alternative. Once a response
     * cleared it, or named another one, the next request goes where the origin says now.
     */
    @Test fun negative_anOpenConnectionToAnAlternativeTheOriginNoLongerNamesIsNotUsed() =
        h3Test {
            for (clears in listOf(true, false)) {
                val other = CompletableDeferred<Int>()

                suspend fun alternative(name: String) =
                    testServer(configure = { http3 { altSvc = false } }) {
                        routing {
                            get("/") { call.respondText("$name ${call.request.httpVersion}") }
                            get("/moved") {
                                call.response.headers.append("Alt-Svc", if (clears) "clear" else "h3=\":${other.await()}\"; ma=3600")
                                call.respondText(name)
                            }
                        }
                    }
                val (second, secondPort) = alternative("second")
                other.complete(secondPort)
                val (first, port) = alternative("first")
                try {
                    client(
                        Source { emptyList() }.source,
                        Http3Discovery.Auto,
                        more = { http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } },
                    ).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        val url = "https://server.test:$port"
                        engine.onAltSvcFrame(io.ktor.http.Url("$url/"), "h3=\":$port\"; ma=3600")
                        withTimeout(10.seconds) { while (engine.altSvcSnapshot(io.ktor.http.Url("$url/")).isEmpty()) yield() }
                        assertEquals("first HTTP/3", c.soon("$url/").bodyAsText())
                        val open = engine.h3.connectionsForTest().single()
                        val again = c.soon("$url/")
                        assertEquals(ProtocolReason.ExistingConnection, again.kuicksilverDiagnostics?.reason, "in use while it is named")
                        assertEquals("first", c.soon("$url/moved").bodyAsText())
                        assertTrue(!open.closed.isCompleted, "still open")
                        assertEquals(if (clears) "first HTTP/1.1" else "second HTTP/3", c.soon("$url/").bodyAsText(), "clears=$clears")
                    }
                } finally {
                    first.stopSuspend(0, 0)
                    second.stopSuspend(0, 0)
                }
            }
        }

    /** A direct connection is no way for a request that goes through a CONNECT-UDP proxy, however open it is. */
    @Test fun negative_aDirectConnectionIsNoWayForAProxiedRequest() =
        h3Test {
            val (server, port) = echServer(null, Names())
            try {
                client(Source(first = h3Record(port)) { awaitCancellation() }.source, Http3Discovery.H3Only).use { c ->
                    val url = "https://server.test:$port/"
                    c.soon(url)
                    val h3 = (c.engine as KuicksilverEngine).h3
                    val key = originKeyOf(io.ktor.http.Url(url))
                    assertEquals(port, h3.openTarget(key)?.port)
                    val proxy =
                        ConnectUdpProxy(
                            io.kuicksilver.http3.UdpProxyTemplate
                                .wellKnown("proxy.test:443"),
                        )
                    assertEquals(null, h3.openTarget(key, udpProxy = proxy))
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /** Records that are in still move the origin to HTTP/3, beside an open TCP connection. */
    @Test fun recordsThatAreInStillOfferHttp3() =
        h3Test {
            val (server, port) = testServer(configure = { http3 { altSvc = false } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val s = Source(later = h3Record(port).let { f -> { n -> f(n) } })
                client(s.source, Http3Discovery.Auto, more = {
                    http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                    network { httpsRecordWait = 1.seconds } // the records are in by then on a busy host too
                }).use { c ->
                    val url = "https://server.test:$port/"
                    assertEquals(HttpProtocolVersion.HTTP_1_1, c.soon(url).version)
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.soon(url).version)
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /** Without ECH from the records nothing forbids a new connection: only the addresses are not waited for. */
    @Test fun negative_aStalledAddressLookupDoesNotHoldUpAnOpenConnection() =
        clientTest {
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                while (readRequest(input).isNotEmpty()) output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
            }) { port ->
                val lookups = AtomicInt(0)
                client(Source { awaitCancellation() }.source, more = {
                    tls { ech { fromHttpsRecords = false } }
                    resolverForTest = { _, p ->
                        if (lookups.incrementAndFetch() > 1) awaitCancellation()
                        listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p))
                    }
                }).use { c ->
                    val url = "https://server.test:$port/"
                    assertEquals(listOf("c0", "c0"), List(2) { c.soon(url).bodyAsText() })
                }
            }
        }

    /** A second WebTransport session joins the open connection, to an endpoint of the records or to the origin itself. */
    @Test fun negative_aSessionOnAnOpenConnectionDoesNotWaitForTheRecords() =
        h3Test {
            for (records in listOf(true, false)) {
                val (server, port) = echServer(null, Names(), webTransport = true)
                try {
                    val s = Source(first = if (records) h3Record(port) else { _ -> emptyList() }) { awaitCancellation() }
                    client(s.source, Http3Discovery.Auto).use { c ->
                        val first = c.webTransport("https://server.test:$port/wt")
                        val second = withTimeout(30.seconds) { c.webTransport("https://server.test:$port/wt") }
                        assertEquals(if (records) 1 else 2, s.asked.load())
                        first.close()
                        second.close()
                    }
                } finally {
                    server.stopSuspend(0, 0)
                }
            }
        }

    /** RFC 7838 section 6: a 421 on the open connection to the alternative removes it, and the origin serves the request. */
    @Test fun negative_a421OnAnOpenConnectionToTheAlternativeGoesToTheOrigin() =
        h3Test {
            val overHttp3 = AtomicInt(0)
            val (server, port) =
                testServer(configure = { http3 { altSvc = false } }) {
                    routing {
                        get("/") {
                            val misdirected = call.request.httpVersion == "HTTP/3" && overHttp3.incrementAndFetch() > 1
                            call.respondText(
                                "a",
                                status = if (misdirected) HttpStatusCode(421, "Misdirected Request") else HttpStatusCode.OK,
                            )
                        }
                    }
                }
            try {
                client(Source { emptyList() }.source, Http3Discovery.Auto, more = {
                    http3 { expert { raceHeadStart = RaceHeadStart.NoRace } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val url = io.ktor.http.Url("https://server.test:$port/")
                    engine.onAltSvcFrame(url, "h3=\":$port\"; ma=3600")
                    withTimeout(10.seconds) { while (engine.altSvcSnapshot(url).isEmpty()) yield() }
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.soon("$url").version)
                    val r = c.soon("$url")
                    assertEquals(2, overHttp3.load(), "the open connection was the way")
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                    assertEquals(FallbackReason.MisdirectedRequest, r.kuicksilverDiagnostics?.fallback)
                    assertTrue(engine.altSvcSnapshot(url).isEmpty(), "the alternative is removed")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    private class Marks : KuicksilverEventListener() {
        val marked = Channel<String>(Channel.UNLIMITED)
        val retries = AtomicInt(0)

        override fun altSvcMarkedBroken(
            origin: String,
            alternative: String,
        ) {
            marked.trySend("$origin $alternative")
        }

        override fun retry(
            request: HttpRequestData,
            attempt: Int,
            cause: Throwable,
        ) {
            if (cause is QuicStalledException) retries.incrementAndFetch()
        }
    }

    /**
     * The open connection, to an endpoint of the records or to the `Alt-Svc` alternative, stalls under a request sent on it
     * before the records were asked for: the stall is watched and judged as on every other way to HTTP/3. A GET goes over
     * TCP, once, a POST fails (RFC 9110 section 9.2.2), and the alternative, where TCP works, is marked broken once.
     */
    @Test fun aStallOnAnOpenConnectionGoesOverTcpAndMarksBroken() =
        h3Test {
            for (records in listOf(true, false)) {
                for (post in listOf(false, true)) {
                    val case = "records=$records post=$post"
                    val posts = AtomicInt(0)
                    val (server, port) =
                        testServer(configure = { http3 { altSvc = false } }) {
                            routing {
                                get("/") { call.respondText("ok") }
                                post("/") {
                                    posts.incrementAndFetch()
                                    call.respondText("posted")
                                }
                            }
                        }
                    val ios = FaultyIos()
                    val marks = Marks()
                    try {
                        val answer: (String) -> List<SvcbRecord> = if (records) h3Record(port) else { _ -> emptyList() }
                        client(Source(first = answer, later = { answer(it) }).source, Http3Discovery.Auto, more = {
                            observability { eventListener = marks }
                            http3 {
                                // without the watch the call would wait for this
                                quic { maxIdleTimeout = 60.seconds }
                                expert { raceHeadStart = RaceHeadStart.NoRace }
                                stall { minSilence = 500.milliseconds }
                                stall { abandonAfter = 2.seconds }
                                endpointIoForTest = { local -> ios.open(local) }
                            }
                        }).use { c ->
                            val engine = c.engine as KuicksilverEngine
                            val url = "https://server.test:$port/"
                            if (!records) {
                                engine.onAltSvcFrame(io.ktor.http.Url(url), "h3=\":$port\"; ma=3600")
                                withTimeout(10.seconds) { while (engine.altSvcSnapshot(io.ktor.http.Url(url)).isEmpty()) yield() }
                            }
                            assertEquals(HttpProtocolVersion.HTTP_3_0, c.soon(url).version, case)
                            val ways = AtomicInt(0)
                            engine.h3.openTargetForTest = { ways.incrementAndFetch() }
                            ios.cut()
                            if (post) {
                                val e = assertFailsWith<Throwable>(case) { withTimeout(30.seconds) { c.post(url) } }
                                assertTrue(generateSequence(e) { it.cause }.any { it is QuicStalledException }, "$case: $e")
                                assertEquals(0, posts.load(), "$case: not repeated")
                            } else {
                                val r = c.soon(url)
                                assertEquals(HttpProtocolVersion.HTTP_1_1, r.version, case)
                                assertEquals(2, r.kuicksilverDiagnostics?.attempts, case)
                                assertEquals(FallbackReason.QuicStalled, r.kuicksilverDiagnostics?.fallback, case)
                                assertTrue(r.kuicksilverDiagnostics?.h3Failure is QuicStalledException, case)
                            }
                            assertEquals(if (post) 0 else 1, marks.retries.load(), case)
                            assertEquals(1, ways.load(), "$case: the open connection was the way")
                            val origin = "https://server.test:$port"
                            assertEquals("$origin server.test:$port", withTimeout(10.seconds) { marks.marked.receive() }, case)
                            assertEquals(FallbackReason.QuicStalled, engine.brokenAltSvc.brokenReason(origin, "server.test:$port"), case)
                            assertEquals(0, engine.altSvcLevelForTest(origin, "server.test:$port"), "$case: one mark")
                            assertTrue(marks.marked.tryReceive().isFailure, "$case: reported once")
                        }
                    } finally {
                        server.stopSuspend(0, 0)
                    }
                }
            }
        }

    /**
     * The origin's own port serves nothing, the TCP endpoint of its records does (RFC 9460 section 3): a stall on an open
     * connection to the record's endpoint, or to the `Alt-Svc` alternative, is judged by the TCP the request goes to.
     */
    @Test fun aStallOnAnOpenConnectionIsJudgedByTheRecordsTcpEndpoint() =
        h3Test {
            for (alternative in listOf(false, true)) {
                val case = "alternative=$alternative"
                val (server, port) =
                    testServer(
                        configure = { http3 { altSvc = false } },
                    ) { routing { get("/") { call.respondText("ok") } } }
                val ios = FaultyIos()
                val marks = Marks()
                try {
                    val alpn = if (alternative) emptyList() else listOf("h3")
                    val answer: (String) -> List<SvcbRecord> =
                        { n ->
                            if (alternative && n.startsWith("_$port.")) {
                                emptyList() // the alternative's own name has none
                            } else {
                                listOf(SvcbRecord(1, "server.test", alpn, false, port, emptyList(), emptyList(), 300, n))
                            }
                        }
                    client(Source(first = answer, later = { answer(it) }).source, Http3Discovery.Auto, more = {
                        observability { eventListener = marks }
                        http3 {
                            expert { raceHeadStart = RaceHeadStart.NoRace }
                            stall { minSilence = 500.milliseconds }
                            stall { abandonAfter = 2.seconds }
                            endpointIoForTest = { local -> ios.open(local) }
                        }
                    }).use { c ->
                        val engine = c.engine as KuicksilverEngine
                        val url = "https://server.test:1025/"
                        if (alternative) {
                            engine.onAltSvcFrame(io.ktor.http.Url(url), "h3=\":$port\"; ma=3600")
                            withTimeout(10.seconds) { while (engine.altSvcSnapshot(io.ktor.http.Url(url)).isEmpty()) yield() }
                        }
                        assertEquals(HttpProtocolVersion.HTTP_3_0, c.soon(url).version, case)
                        ios.cut()
                        assertEquals(HttpProtocolVersion.HTTP_1_1, c.soon(url).version, case)
                        val marked = withTimeout(10.seconds) { marks.marked.receive() }
                        assertEquals("https://server.test:1025 server.test:$port", marked, case)
                    }
                } finally {
                    server.stopSuspend(0, 0)
                }
            }
        }
}
