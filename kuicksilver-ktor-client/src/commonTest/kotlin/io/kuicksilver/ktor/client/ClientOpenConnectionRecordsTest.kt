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
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http2.runtime.H2ServerStream
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration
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

    /** Records that are in still move the origin to HTTP/3, beside an open TCP connection. */
    @Test fun recordsThatAreInStillOfferHttp3() =
        h3Test {
            val (server, port) = testServer(configure = { http3 { altSvc = false } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val s = Source(later = h3Record(port).let { f -> { n -> f(n) } })
                client(s.source, Http3Discovery.Auto, more = { http3 { expert { raceHeadStart = RaceHeadStart.NoRace } } }).use { c ->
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
}
