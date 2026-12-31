// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    io.kuicksilver.annotations.DelicateKuicksilverApi::class,
)

package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.takeFrom
import io.ktor.server.request.host
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.afterRequestHeadersForTest
import io.kuicksilver.ktor.client.h3.Destination
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.ServerTlsOverride
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyResult
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.io.readString
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Connection coalescing (`pool { coalescing }`, ADR-0018; RFC 9113 section 9.1.1, RFC 9114 section 3.3, RFC 9110 sections
 * 4.3.3 and 15.5.20). The test server's certificate names `server.test`, `*.wild.test`, 127.0.0.1 and ::1; the resolver maps
 * the names to 127.0.0.1 unless a test says otherwise. Over HTTP/2 the server answers with the client's TCP port, which
 * tells connections apart; over HTTP/3 the engine's pool says how many connections there are.
 */
@OptIn(ExperimentalAtomicApi::class)
class ClientCoalescingTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A resolver over [map] that the test may change between calls; names it does not hold resolve to 127.0.0.1. */
    private class MapDns(
        var map: Map<String, List<IpAddress>> = emptyMap(),
    ) : Dns {
        override suspend fun lookup(host: String): List<IpAddress> = map[host] ?: listOf(IpAddress.parse("127.0.0.1"))
    }

    private fun client(
        coalescing: Boolean = true,
        dns: Dns = MapDns(),
        discovery: Http3Discovery? = null,
        engine: KuicksilverEngineConfig.() -> Unit = {},
    ) = testClient(discovery, engine = {
        pool { this.coalescing = coalescing }
        network { this.dns = dns }
        proxies { resolver = ProxyResolvers.None }
        engine()
    })

    private fun engine(c: io.ktor.client.HttpClient) = c.engine as KuicksilverEngine

    /** The engine's Warn lines and above. */
    private class RecordingLogger : io.kuicksilver.quic.KuicksilverLogger {
        private val all = kotlin.concurrent.atomics.AtomicReference(emptyList<String>())
        val lines: List<String> get() = all.load()

        override fun isEnabled(level: io.kuicksilver.quic.LogLevel): Boolean = level >= io.kuicksilver.quic.LogLevel.Warn

        override fun log(
            level: io.kuicksilver.quic.LogLevel,
            message: String,
            cause: Throwable?,
        ) {
            while (true) {
                val l = all.load()
                if (all.compareAndSet(l, l + message)) break
            }
        }
    }

    /** A TLS server with HTTP/2 (no HTTP/3) answering `<host>|<client port>`; [sni] gives it an `sniSelector` (every name). */
    private suspend fun h2Server(
        sni: Boolean = false,
        extra: io.ktor.server.routing.Routing.() -> Unit = {},
    ) = testServer(configure = {
        http2 { enabled = true }
        http3 { enabled = false }
    }, tls = {
        if (sni) tls { sniSelector = { ServerTlsOverride(ClientFixtures.identity()) } }
    }) {
        routing {
            get("/") { call.respondText("${call.request.host()}|${call.request.local.remotePort}") }
            post("/") { call.respondText("${call.request.host()}|${call.request.local.remotePort}|${call.receiveText()}") }
            extra()
        }
    }

    private suspend fun io.ktor.client.HttpClient.text(url: String): Pair<String, String> {
        val r = get(url)
        assertEquals(HttpProtocolVersion.HTTP_2_0, r.version, url)
        val (host, port) = r.bodyAsText().split('|')
        return host to port
    }

    // ---- HTTP/2 ----

    /** Two origins under one wildcard certificate at one address: the second origin's request goes on the first's connection. */
    @Test fun h2CoalescesAnOriginTheCertificateCovers() =
        clientTest {
            val (server, port) = h2Server()
            try {
                client().use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    val b = c.text("https://b.wild.test:$port/")
                    assertEquals("a.wild.test", a.first)
                    assertEquals("b.wild.test", b.first, "the request names its own origin")
                    assertEquals(a.second, b.second, "one TCP connection")
                    assertEquals(1, engine(c).h1.h2.connectionCount)
                    // and back: the first origin's route still finds its own connection
                    assertEquals(a.second, c.text("https://a.wild.test:$port/").second)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The address literal 127.0.0.1 is an origin too (RFC 9110 section 4.3.5): the certificate's iPAddress entry covers it. */
    @Test fun h2CoalescesAnIpLiteralTheCertificateNames() =
        clientTest {
            val (server, port) = h2Server()
            try {
                client().use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    val ip = c.text("https://127.0.0.1:$port/")
                    assertEquals(a.second, ip.second)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** ADR-0018, off by default: without the setting every origin gets connections of its own, as before. */
    @Test fun negative_h2OffByDefaultNeverCoalesces() =
        clientTest {
            assertFalse(KuicksilverEngineConfig().pool.coalescing)
            val (server, port) = h2Server()
            try {
                client(coalescing = false).use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    val b = c.text("https://b.wild.test:$port/")
                    assertNotEquals(a.second, b.second)
                    assertEquals(2, engine(c).h1.h2.connectionCount)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9113 section 9.1.1: "connection reuse additionally depends on having a certificate that is valid for the host in
     * the URI". `other.test`, `wild.test` and `x.b.wild.test` resolve to the connection's address, but the certificate names
     * none of them: each request takes a connection of its own, whose handshake then fails the name check. The server here
     * answers any authority (no 421 of its own), so a request that had gone on the open connection would have succeeded.
     */
    @Test fun negative_h2ACertificateThatDoesNotCoverTheHostIsNotReused() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r ->
                r.respond(200, listOf("content-type" to "text/plain"))
                r.sendBody(ByteReadChannel("ok".encodeToByteArray()))
            }) { port, log ->
                client().use { c ->
                    assertEquals("ok", c.get("https://a.wild.test:$port/").bodyAsText())
                    for (host in listOf("other.test", "wild.test", "x.b.wild.test")) {
                        val e = assertFailsWith<Throwable>(host) { c.get("https://$host:$port/") }
                        assertTrue(generateSequence(e) { it.cause }.any { it is TlsException }, "$host: $e")
                    }
                    assertEquals(1, engine(c).h1.h2.connectionCount)
                    assertEquals(1, log.acceptCount, "only the first handshake completed")
                }
            }
        }

    /**
     * RFC 9110 section 4.3.3: the client must believe "that it could open a connection to that host for that URI", in practice
     * "a DNS query to check that the origin's host contains the same server IP address as the established connection".
     * `b.wild.test` resolves to ::1 only, where nothing listens: it is not sent on the connection to 127.0.0.1, whose
     * certificate covers it, and fails on its own connection.
     */
    @Test fun negative_h2AnotherAddressIsNotReused() =
        clientTest {
            val (server, port) = h2Server()
            try {
                val dns = MapDns(mapOf("b.wild.test" to listOf(IpAddress.parse("::1"))))
                client(dns = dns).use { c ->
                    c.text("https://a.wild.test:$port/")
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    assertEquals(1, engine(c).h1.h2.connectionCount)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The address is checked for every request: once `b.wild.test` resolves elsewhere, its requests leave the connection. */
    @Test fun negative_h2AnAddressThatChangedEndsTheReuse() =
        clientTest {
            val (server, port) = h2Server()
            try {
                val dns = MapDns()
                client(dns = dns).use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    assertEquals(a.second, c.text("https://b.wild.test:$port/").second)
                    dns.map = mapOf("b.wild.test" to listOf(IpAddress.parse("::1")))
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Another port is another origin and another destination: a second server on it serves it, not the first's connection. */
    @Test fun negative_h2AnotherPortIsNotReused() =
        clientTest {
            val (one, port1) = h2Server()
            val (two, port2) = h2Server()
            try {
                client().use { c ->
                    val a = c.text("https://a.wild.test:$port1/")
                    val b = c.text("https://b.wild.test:$port2/")
                    assertNotEquals(a.second, b.second)
                    assertEquals(2, engine(c).h1.h2.connectionCount)
                }
            } finally {
                one.stop(100, 500)
                two.stop(100, 500)
            }
        }

    /**
     * RFC 9113 section 9.1.1: "TLS termination might be performed by a middlebox that uses the TLS Server Name Indication
     * ... to select an origin server", and such a server answers 421 to a request for another name (our server does, with an
     * `sniSelector`). RFC 9110 section 15.5.20: the client "MAY retry the request, whether or not the request method is
     * idempotent, over a different connection, such as a fresh connection specific to the target resource's origin". The
     * coalesced request goes once more on a connection of its own; later requests of that origin stay there, and the first
     * origin keeps its connection.
     */
    @Test fun h2MisdirectedIsSentOnceMoreOnAConnectionOfItsOwn() =
        clientTest {
            val (server, port) = h2Server(sni = true)
            try {
                client().use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    val r = c.get("https://b.wild.test:$port/")
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the 421 and the repeat")
                    val b = r.bodyAsText().split('|')
                    assertNotEquals(a.second, b[1])
                    // a POST is repeated too (section 15.5.20: "whether or not the request method is idempotent")
                    val p = c.post("https://c.wild.test:$port/") { setBody("payload") }
                    assertEquals(HttpStatusCode.OK, p.status)
                    assertTrue(p.bodyAsText().endsWith("|payload"))
                    assertEquals(b[1], c.text("https://b.wild.test:$port/").second, "b.wild.test now has its own connection")
                    assertEquals(a.second, c.text("https://a.wild.test:$port/").second)
                    assertEquals(3, engine(c).h1.h2.connectionCount)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Exactly once: a 421 on the origin's own connection is the call's answer, not another repeat. */
    @Test fun negative_h2MisdirectedIsRepeatedOnlyOnce() =
        clientTest {
            val asked = AtomicInt(0)
            val (server, port) =
                h2Server(extra = {
                    get("/always") {
                        asked.addAndFetch(1)
                        call.respondText("no", status = HttpStatusCode(421, "Misdirected Request"))
                    }
                })
            try {
                client().use { c ->
                    c.text("https://a.wild.test:$port/")
                    val r = c.get("https://b.wild.test:$port/always")
                    assertEquals(421, r.status.value)
                    assertEquals(2, asked.load())
                    assertEquals(2, engine(c).h1.h2.connectionCount)
                    // a 421 to a request on its own connection repeats nothing
                    assertEquals(421, c.get("https://a.wild.test:$port/always").status.value)
                    assertEquals(3, asked.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A streamed body the 421'd attempt consumed cannot go again: the call fails with RequestBodyConsumedException, as after other 421s.
     * The 421 comes after the server read the body, so the body has started whatever the timing: the engine's own 421 for
     * the SNI's other name answers the request's head at once, and a client slower than the server there (an Android 7
     * emulator) sees it before its body starts, which leaves the body whole for the repeat (the next test).
     */
    @Test fun negative_h2MisdirectedStreamedBodyIsNotReplayed() =
        clientTest {
            val received = AtomicInt(0)
            val (server, port) =
                h2Server(extra = {
                    post("/consumed") {
                        assertEquals("streamed", call.receiveText())
                        received.addAndFetch(1)
                        call.respondText("no", status = HttpStatusCode(421, "Misdirected Request"))
                    }
                })
            try {
                client().use { c ->
                    c.text("https://a.wild.test:$port/")
                    val consumed =
                        assertFailsWith<RequestBodyConsumedException> {
                            c.post("https://b.wild.test:$port/consumed") { setBody(ByteReadChannel("streamed".encodeToByteArray())) }
                        }
                    // the name the exception had before 0.3.0 still catches it (a `catch (e: H3BodyConsumed)` of 0.2 code)
                    @Suppress("DEPRECATION")
                    assertTrue((consumed as Throwable) is H3BodyConsumed)
                    assertEquals(1, received.load(), "the body went once, on the coalesced connection, and not again")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The 421 came before the streamed body started (the engine's own 421 for the SNI's other name, which `Expect:
     * 100-continue` waits for): no byte of it was taken, so the repeat on b's own connection sends all of it (RFC 9110
     * section 15.5.20), and the call does not fail with RequestBodyConsumedException. The coalesced attempt's wait is the answer itself
     * ([io.kuicksilver.ktor.client.h2.H2Pool.continueWaitForTest]), not CONTINUE_TIMEOUT's 1 s, which a loaded runner's
     * 421 missed (on a loaded runner): the body then started first and the call rightly failed with RequestBodyConsumedException.
     */
    @Test fun h2MisdirectedBeforeTheStreamedBodyStartedSendsItInFull() =
        clientTest {
            val (server, port) = h2Server(sni = true)
            try {
                client().use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    val first = kotlin.concurrent.atomics.AtomicBoolean(true)
                    // the coalesced attempt waits for the 421 however late it comes; the repeat keeps the engine's bound
                    engine(c).h1.h2.continueWaitForTest = { s ->
                        val coalesced = first.compareAndSet(true, false)
                        if (coalesced) withTimeout(10.seconds) { s.awaitAnswer(Long.MAX_VALUE) } else s.awaitAnswer(1000L)
                    }
                    val r =
                        c.post("https://b.wild.test:$port/") {
                            header("Expect", "100-continue")
                            setBody(ByteReadChannel("streamed".encodeToByteArray()))
                        }
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the 421 and the repeat")
                    val (host, b, body) = r.bodyAsText().split('|')
                    assertEquals("b.wild.test", host)
                    assertNotEquals(a.second, b, "the repeat went on b's own connection")
                    assertEquals("streamed", body)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The same without an expectation: the 421 to the head overtook the start of the streamed body. The repeat needs the body
     * whole, so none of it goes to the server that refused the request.
     */
    @Test fun h2MisdirectedThatOvertookTheStreamedBodySendsItInFull() =
        clientTest {
            val (server, port) = h2Server(sni = true)
            try {
                client().use { c ->
                    c.text("https://a.wild.test:$port/")
                    val first = kotlin.concurrent.atomics.AtomicBoolean(true)
                    engine(c).h1.h2.beforeBodyForTest = { s ->
                        if (first.compareAndSet(true, false)) withTimeout(10.seconds) { s.awaitAnswer(Long.MAX_VALUE) }
                    }
                    val r = c.post("https://b.wild.test:$port/") { setBody(ByteReadChannel("streamed".encodeToByteArray())) }
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the 421 and the repeat")
                    assertEquals("streamed", r.bodyAsText().split('|')[2])
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * ADR-0018: "Connections through a proxy ... are never shared". `b.wild.test` goes through a CONNECT proxy, `a.wild.test`
     * directly: b's request takes the tunnel, never a's direct connection (another route, the application's privacy choice).
     */
    @Test fun negative_h2ARequestThroughAProxyNeverTakesADirectConnection() =
        clientTest {
            val (server, port) = h2Server()
            try {
                ClientProxyTest().tunnelProxy(port) { proxyPort, head ->
                    client(engine = {
                        proxies {
                            resolver =
                                ProxyResolver { u -> if (u.host == "b.wild.test") ResolvedProxy.http("127.0.0.1", proxyPort) else null }
                        }
                    }).use { c ->
                        val a = c.text("https://a.wild.test:$port/")
                        val b = c.text("https://b.wild.test:$port/")
                        assertNotEquals(a.second, b.second)
                    }
                    assertTrue(head().first().startsWith("CONNECT b.wild.test:$port "), "${head()}")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** And the other way: a connection through a proxy carries no other origin, whatever its certificate covers. */
    @Test fun negative_h2AConnectionThroughAProxyCarriesNoOtherOrigin() =
        clientTest {
            val (server, port) = h2Server()
            try {
                ClientProxyTest().tunnelProxy(port) { proxyPort, head ->
                    client(engine = {
                        proxies {
                            resolver =
                                ProxyResolver { u -> if (u.host == "a.wild.test") ResolvedProxy.http("127.0.0.1", proxyPort) else null }
                        }
                    }).use { c ->
                        val a = c.text("https://a.wild.test:$port/")
                        val b = c.text("https://b.wild.test:$port/")
                        assertNotEquals(a.second, b.second)
                        assertEquals(2, engine(c).h1.h2.connectionCount)
                    }
                    assertTrue(head().first().startsWith("CONNECT a.wild.test:$port "), "${head()}")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** TOFU keeps a key per name from a handshake with that name: no request of another name goes on the connection. */
    @Test fun negative_h2TofuNeverCoalesces() =
        clientTest {
            val (server, port) = h2Server()
            try {
                val store =
                    object : io.kuicksilver.tls.TofuStore {
                        val pins = HashMap<String, io.kuicksilver.tls.SpkiSha256>()

                        override suspend fun get(name: String) = pins[name]

                        override suspend fun put(
                            name: String,
                            pin: io.kuicksilver.tls.SpkiSha256,
                        ) {
                            pins[name] = pin
                        }
                    }
                client(engine = { tls { trust = TrustConfig.Tofu(store) } }).use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    val b = c.text("https://b.wild.test:$port/")
                    assertNotEquals(a.second, b.second)
                    // and a's own connection is left alone: Tofu's refusal is no reason to retire it
                    assertEquals(a.second, c.text("https://a.wild.test:$port/").second)
                    assertEquals(2, engine(c).h1.h2.connectionCount)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    private fun tofuStore() =
        object : io.kuicksilver.tls.TofuStore {
            private val pins = HashMap<String, io.kuicksilver.tls.SpkiSha256>()
            private val lock = kotlinx.coroutines.sync.Mutex()

            override suspend fun get(name: String) = lock.withLock { pins[name] }

            override suspend fun put(
                name: String,
                pin: io.kuicksilver.tls.SpkiSha256,
            ) {
                lock.withLock { pins[name] = pin }
            }
        }

    /**
     * RFC 9110 section 4.3.3 attributes authority over another origin's connection only "if the URI origin's host matches
     * any of the hosts present in the server's certificate": under an ExpectedName the certificate is checked against a
     * configured name instead, so nothing is coalesced (plain and pinned).
     */
    @Test fun negative_h2ExpectedNameNeverCoalesces() =
        clientTest {
            val (server, port) = h2Server()
            try {
                val named = TrustConfig.ExpectedName("server.test", ClientFixtures.trust)
                val pinned = TrustConfig.Pinned(setOf(Certificate(TestCerts.server).spkiSha256), base = named)
                for (trust in listOf(named, pinned)) {
                    client(engine = { tls { this.trust = trust } }).use { c ->
                        val a = c.text("https://a.wild.test:$port/")
                        val b = c.text("https://b.wild.test:$port/")
                        assertNotEquals(a.second, b.second, "$trust")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A trust that the verifier of each check decides: [revoked] refuses every chain, [refusedHosts] only those names. */
    private class Switchable {
        @kotlin.concurrent.Volatile var revoked = false

        @kotlin.concurrent.Volatile var refusedHosts: Set<String> = emptySet()

        @kotlin.concurrent.Volatile var ownReason: io.kuicksilver.tls.VerifyReason = io.kuicksilver.tls.VerifyReason.Revoked

        val trust =
            TrustConfig.Custom { chain, name, _ ->
                if (revoked || name in refusedHosts) {
                    VerifyResult.Rejected(io.kuicksilver.tls.VerifyReason.Revoked)
                } else {
                    VerifyResult.Accepted(chain)
                }
            }
    }

    /**
     * RFC 9114 section 3.3: "If the reason the certificate cannot be verified might apply to other origins already
     * associated with the connection, the client SHOULD revalidate the server certificate for those origins". The
     * certificate is revoked after a's handshake: b's check fails, a's own check fails too, so a's connection is retired
     * (GOAWAY) and the retirement is logged; b's own handshake is refused as it should be, and a's next request (the
     * certificate fine again) opens a new connection, whose handshake verified it.
     */
    @Test fun negative_h2ARevokedCertificateRetiresTheConnection() =
        clientTest {
            val (server, port) = h2Server()
            try {
                val sw = Switchable()
                val log = RecordingLogger()
                client(engine = {
                    tls { trust = sw.trust }
                    observability { logger = log }
                }).use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    sw.revoked = true
                    val e = assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    assertTrue(generateSequence(e) { it.cause }.any { it is TlsException }, "$e")
                    assertTrue(log.lines.any { "no longer passes" in it && "Revoked" in it }, "${log.lines}")
                    sw.revoked = false
                    assertNotEquals(a.second, c.text("https://a.wild.test:$port/").second, "a new connection for a")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Retirement only for a reason that holds for the connection's own origin: a verifier that refuses b alone (its own
     * policy, its pins) refuses b and leaves a's connection as it is.
     */
    @Test fun negative_h2ARefusalOfTheNewHostAloneKeepsTheConnection() =
        clientTest {
            val (server, port) = h2Server()
            try {
                val sw = Switchable()
                client(engine = { tls { trust = sw.trust } }).use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    sw.refusedHosts = setOf("b.wild.test")
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    assertEquals(a.second, c.text("https://a.wild.test:$port/").second, "a keeps its connection")
                    assertEquals(1, engine(c).h1.h2.connectionCount)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A 421 refuses the host on that connection for good: once b's own connection is gone, b opens another rather than
     * going back to a's connection (and getting the 421 again).
     */
    @Test fun negative_h2AfterA421TheHostNeverReturnsToTheConnection() =
        clientTest {
            val (server, port) = h2Server(sni = true)
            try {
                client().use { c ->
                    val a = c.text("https://a.wild.test:$port/")
                    assertEquals(2, c.get("https://b.wild.test:$port/").kuicksilverDiagnostics!!.attempts)
                    val own =
                        engine(c)
                            .h1.h2
                            .connectionsForTest()
                            .single { it.ownHost == "b.wild.test" }
                    own.client.shutdown()
                    withTimeout(10.seconds) { own.client.awaitClosed() }
                    val r = c.get("https://b.wild.test:$port/")
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertEquals(1, r.kuicksilverDiagnostics!!.attempts, "no second 421")
                    assertNotEquals(a.second, r.bodyAsText().split('|')[1])
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 7541 section 7.1: a shared compression context lets one origin's requests probe another's field values. On a
     * connection other origins may share, `cookie` goes as a literal never indexed whatever its length; on one that never
     * carries another origin (coalescing off) a cookie of 20 bytes or more is indexed as before (shorter ones never are,
     * section 7.1.3).
     */
    @Test fun negative_cookiesAreNeverIndexedOnAConnectionOthersMayShare() =
        clientTest {
            val seen = kotlin.concurrent.atomics.AtomicReference(emptyList<Pair<String?, List<String>>>())
            tlsH2WithSilentUdp(onRequest = { _, r ->
                val e = r.authority to r.neverIndexed.map { it.first.lowercase() }
                while (true) {
                    val l = seen.load()
                    if (seen.compareAndSet(l, l + e)) break
                }
                r.respond(200, listOf("content-type" to "text/plain"))
                r.sendBody(ByteReadChannel("ok".encodeToByteArray()))
            }) { port, _ ->
                for (coalescing in listOf(true, false)) {
                    seen.store(emptyList())
                    client(coalescing = coalescing).use { c ->
                        c.get("https://a.wild.test:$port/") { header("Cookie", "session=0123456789abcdefghij") }.bodyAsText()
                        c.get("https://b.wild.test:$port/") { header("Cookie", "tracker=0123456789abcdefghij") }.bodyAsText()
                    }
                    val all = seen.load()
                    assertEquals(2, all.size)
                    assertTrue(all.all { ("cookie" in it.second) == coalescing }, "coalescing=$coalescing: $all")
                }
            }
        }

    /**
     * A resumed connection keeps the chain of its full handshake (the ticket's), intermediates included: it is checked for
     * another origin as a fresh one is, not taken for a leaf without its issuer.
     */
    @Test fun aResumedConnectionKeepsItsWholeChain() =
        clientTest {
            val identity =
                io.kuicksilver.tls.TlsIdentity.fromDer(
                    listOf(TestCerts.serverViaIntermediate, TestCerts.intermediate),
                    TestCerts.serverViaIntermediateKey.copyOf(),
                )
            val (server, port) =
                testServer(configure = {
                    http2 { enabled = true }
                    http3 { enabled = false }
                }, tls = { tls { sniSelector = { ServerTlsOverride(identity) } } }) {
                    routing { get("/") { call.respondText("ok") } }
                }
            try {
                client().use { c ->
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                    val first =
                        engine(c)
                            .h1.h2
                            .connectionsForTest()
                            .single()
                    first.client.shutdown()
                    withTimeout(10.seconds) { first.client.awaitClosed() }
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                    val again =
                        engine(c)
                            .h1.h2
                            .connectionsForTest()
                            .single()
                    assertTrue(again.resumed, "the second connection resumed")
                    assertEquals(2, again.peerChain.size, "leaf and intermediate")
                    val config = (c.engine.config as KuicksilverEngineConfig)
                    assertEquals(
                        Coalesce.Yes,
                        config.checkCoalescing(again.peer!!, "server.test", port, config.newRequestDns(), listOf("h2", "http/1.1")),
                    )
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 7838 section 4: an ALTSVC frame on a request stream is for that stream's origin, which the frame does not name. On
     * a connection that carries other origins too it would be taken for the connection's own: such frames are ignored
     * there (the `Alt-Svc` field of the response is the response's origin's, as always). On the origin's own connection
     * the same frame is heard.
     */
    @Test fun negative_anAltSvcFrameOnACoalescedStreamIsNotTakenForTheConnectionsOrigin() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r ->
                if (r.authority?.startsWith("b.wild.test") == true) r.altSvc("h3=\":1\"; ma=60")
                r.respond(200, listOf("content-type" to "text/plain"))
                r.sendBody(ByteReadChannel("ok".encodeToByteArray()))
            }) { port, _ ->
                for (coalescing in listOf(true, false)) {
                    client(coalescing = coalescing, discovery = Http3Discovery.Auto).use { c ->
                        assertEquals("ok", c.get("https://a.wild.test:$port/").bodyAsText())
                        assertEquals("ok", c.get("https://b.wild.test:$port/").bodyAsText())
                        assertEquals(if (coalescing) 1 else 2, engine(c).h1.h2.connectionCount)
                        assertEquals(if (coalescing) 0L else 1L, engine(c).altSvcFramesReceived, "coalescing=$coalescing")
                    }
                }
            }
        }

    // ---- HTTP/3 ----

    private suspend fun h3Server(sni: Boolean = false) =
        testServer(tls = { if (sni) tls { sniSelector = { ServerTlsOverride(ClientFixtures.identity()) } } }) {
            routing { get("/") { call.respondText("${call.request.host()}|${call.request.local.version}") } }
        }

    private suspend fun io.ktor.client.HttpClient.h3(url: String): String {
        val r = get(url)
        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version, url)
        return r.bodyAsText()
    }

    /** RFC 9114 section 3.3: "this connection MAY be reused for requests with multiple different URI authority components". */
    @Test fun h3CoalescesAnOriginTheCertificateCovers() =
        h3Test {
            val (server, port) = h3Server()
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    assertEquals("a.wild.test|HTTP/3", c.h3("https://a.wild.test:$port/"))
                    assertEquals("b.wild.test|HTTP/3", c.h3("https://b.wild.test:$port/"))
                    assertEquals("b.wild.test|HTTP/3", c.h3("https://b.wild.test:$port/"))
                    assertEquals(1, engine(c).h3.connectionsForTest().size)
                    assertEquals(1, engine(c).h3.sharedForTest.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun negative_h3OffByDefaultNeverCoalesces() =
        h3Test {
            val (server, port) = h3Server()
            try {
                client(coalescing = false, discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    c.h3("https://b.wild.test:$port/")
                    assertEquals(2, engine(c).h3.connectionsForTest().size)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9114 section 3.3: "If the certificate is not acceptable with regard to the new origin for any reason, the
     * connection MUST NOT be reused and a new connection SHOULD be established for the new origin": `other.test`'s own
     * handshake then fails its name check.
     */
    @Test fun negative_h3ACertificateThatDoesNotCoverTheHostIsNotReused() =
        h3Test {
            val (server, port) = h3Server()
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val e = assertFailsWith<Throwable> { c.get("https://other.test:$port/") }
                    assertTrue(generateSequence(e) { it.cause }.any { it is TlsException }, "$e")
                    assertEquals(0, engine(c).h3.sharedForTest.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9114 section 3.3 with RFC 9110 section 15.5.20: the coalesced request's 421 sends it once more on its own connection. */
    @Test fun h3MisdirectedIsSentOnceMoreOnAConnectionOfItsOwn() =
        h3Test {
            val (server, port) = h3Server(sni = true)
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val r = c.get("https://b.wild.test:$port/")
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertEquals("b.wild.test|HTTP/3", r.bodyAsText())
                    assertEquals(2, r.kuicksilverDiagnostics!!.attempts)
                    assertEquals(2, engine(c).h3.connectionsForTest().size)
                    // b.wild.test's own connection from now on
                    assertEquals("b.wild.test|HTTP/3", c.h3("https://b.wild.test:$port/"))
                    assertEquals(2, engine(c).h3.connectionsForTest().size)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Tofu never coalesces over HTTP/3 either, and a's connection stays a's. */
    @Test fun negative_h3TofuNeverCoalesces() =
        h3Test {
            val (server, port) = h3Server()
            try {
                client(discovery = Http3Discovery.H3Only, engine = { tls { trust = TrustConfig.Tofu(tofuStore()) } }).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val a = engine(c).h3.connectionsForTest().single()
                    c.h3("https://b.wild.test:$port/")
                    c.h3("https://a.wild.test:$port/")
                    assertEquals(0, engine(c).h3.sharedForTest.load())
                    assertTrue(a in engine(c).h3.connectionsForTest(), "a keeps its connection")
                    assertEquals(2, engine(c).h3.connectionsForTest().size)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 9110 section 4.3.3 over HTTP/3: an alternative name resolving elsewhere is not sent on a's connection. */
    @Test fun negative_h3AnotherAddressIsNotReused() =
        h3Test {
            val (server, port) = h3Server()
            try {
                val dns = MapDns(mapOf("b.wild.test" to listOf(IpAddress.parse("::1"))))
                client(dns = dns, discovery = Http3Discovery.H3Only, engine = { connectTimeout = 3.seconds }).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    assertEquals(0, engine(c).h3.sharedForTest.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The address is checked for every request over HTTP/3 too: a filing under a's connection is left once b moves. */
    @Test fun negative_h3AnAddressThatChangedEndsTheReuse() =
        h3Test {
            val (server, port) = h3Server()
            try {
                val dns = MapDns()
                client(dns = dns, discovery = Http3Discovery.H3Only, engine = { connectTimeout = 3.seconds }).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    c.h3("https://b.wild.test:$port/")
                    assertEquals(1, engine(c).h3.sharedForTest.load())
                    dns.map = mapOf("b.wild.test" to listOf(IpAddress.parse("::1")))
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    assertEquals("a.wild.test|HTTP/3", c.h3("https://a.wild.test:$port/"), "a's connection is a's still")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A 421 over HTTP/3 refuses the host on that connection for good, as over HTTP/2. */
    @Test fun negative_h3AfterA421TheHostNeverReturnsToTheConnection() =
        h3Test {
            val (server, port) = h3Server(sni = true)
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val a = engine(c).h3.connectionsForTest().single()
                    assertEquals(2, c.get("https://b.wild.test:$port/").kuicksilverDiagnostics!!.attempts)
                    val own = engine(c).h3.connectionsForTest().single { it !== a }
                    own.close()
                    withTimeout(10.seconds) { own.closed.join() }
                    val r = c.get("https://b.wild.test:$port/")
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertEquals(1, r.kuicksilverDiagnostics!!.attempts, "no second 421")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    private suspend fun h3StrictServer(asked: AtomicInt) =
        testServer {
            routing {
                get("/") { call.respondText("${call.request.host()}|${call.request.local.version}") }
                get("/always") {
                    asked.addAndFetch(1)
                    call.respondText("no", status = HttpStatusCode(421, "Misdirected Request"))
                }
                post("/always") {
                    // the body is read first: the 421 comes after the client sent it all
                    call.receiveText()
                    asked.addAndFetch(1)
                    call.respondText("no", status = HttpStatusCode(421, "Misdirected Request"))
                }
            }
        }

    /** Exactly once over HTTP/3: a 421 on the origin's own connection is the call's answer. */
    @Test fun negative_h3MisdirectedIsRepeatedOnlyOnce() =
        h3Test {
            val asked = AtomicInt(0)
            val (server, port) = h3StrictServer(asked)
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val r = c.get("https://b.wild.test:$port/always")
                    assertEquals(421, r.status.value)
                    assertEquals(2, asked.load())
                    assertEquals(421, c.get("https://a.wild.test:$port/always").status.value)
                    assertEquals(3, asked.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A streamed body the coalesced attempt sent cannot go again over HTTP/3 either: RequestBodyConsumedException, no repeat. */
    @Test fun negative_h3MisdirectedStreamedBodyIsNotReplayed() =
        h3Test {
            val asked = AtomicInt(0)
            val (server, port) = h3StrictServer(asked)
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    assertFailsWith<RequestBodyConsumedException> {
                        c.post("https://b.wild.test:$port/always") { setBody(ByteReadChannel("streamed".encodeToByteArray())) }
                    }
                    assertEquals(1, asked.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9110 section 15.5.20 over HTTP/3 with a streamed body: the server answers 421 before the body has a byte (the
     * application writes it only once the request reached a handler), so nothing of it was taken and the same channel goes
     * again, on b's own connection, and gets its 200.
     */
    @Test fun h3MisdirectedStreamedBodyNotYetSentIsSentAgain() =
        h3Test {
            val arrived = kotlinx.coroutines.CompletableDeferred<Unit>()
            val (server, port) =
                testServer(tls = { tls { sniSelector = { ServerTlsOverride(ClientFixtures.identity()) } } }) {
                    routing {
                        get("/") { call.respondText("${call.request.host()}|${call.request.local.version}") }
                        post("/echo") {
                            arrived.complete(Unit)
                            call.respondText("${call.request.host()}|${call.receiveText()}")
                        }
                    }
                }
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val body =
                        io.ktor.utils.io
                            .ByteChannel()
                    // the first attempt's sender waits in the empty channel: it is stopped and waited for before the repeat
                    // reads, never two readers at once
                    val left = kotlin.concurrent.atomics.AtomicInt(-1)
                    engine(c).h3.misdirectedSettledForTest = { left.store(it) }
                    kotlinx.coroutines.coroutineScope {
                        val writer =
                            launch {
                                arrived.await()
                                body.writeStringUtf8("streamed")
                                body.flushAndClose()
                            }
                        val r = c.post("https://b.wild.test:$port/echo") { setBody(body) }
                        assertEquals(HttpStatusCode.OK, r.status)
                        assertEquals("b.wild.test|streamed", r.bodyAsText())
                        assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the 421 and the repeat")
                        writer.join()
                    }
                    assertEquals(0, left.load(), "no reader of the first attempt was left")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The order windows-jvm met (run 46621432166): on another origin's connection the server stops b's request
     * (STOP_SENDING, H3_NO_ERROR) before its 421, and the stop reaches the client while it flushes the request's head
     * ([io.kuicksilver.http3.afterRequestHeadersForTest] holds the client between writing the head and flushing it until
     * the stop closed the stream's output; the 421 comes after). Not a byte of the streamed body was taken, so the 421's
     * repeat sends it whole on b's own connection and gets its echo (RFC 9114 section 4.1, RFC 9110 section 15.5.20).
     * Before, the stop cancelled the application's channel the repeat was to send, and the call failed with "stream 4
     * stopped by Peer with code 256".
     */
    @Test fun h3StopBeforeThe421LeavesTheStreamedBodyForTheRepeat() {
        val dropped = kotlinx.coroutines.CompletableDeferred<Unit>()
        h3StopOnAnotherOriginsConnection(
            answer = { r -> answer421AfterTheClientDroppedIt(r, dropped) },
        ) { c, port, repeatArrived ->
            engine(c).h3.misdirectedSettledForTest = { dropped.complete(Unit) }
            val body =
                io.ktor.utils.io
                    .ByteChannel()
            kotlinx.coroutines.coroutineScope {
                val writer =
                    launch {
                        repeatArrived.await()
                        body.writeStringUtf8("streamed")
                        body.flushAndClose()
                    }
                val r = kotlinx.coroutines.withTimeout(20.seconds) { c.post("https://b.wild.test:$port/echo") { setBody(body) } }
                assertEquals(HttpStatusCode.OK, r.status)
                assertEquals("streamed", r.bodyAsText())
                assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the 421 and the repeat")
                writer.join()
            }
        }
    }

    /**
     * The raw server's 421 in the order CI run 10 met (JDK 25 and API 24): the client takes the 421's head, drops the answer
     * and stops the stream (STOP_SENDING and RESET_STREAM with H3_REQUEST_CANCELLED, RFC 9114 section 4.1.1) before the
     * server's FIN went out, so the server's finish() fails with that code. Forced here: the server finishes only once the
     * client dropped the 421 ([dropped], completed by the client's hook after it stopped the stream), and that finish may
     * fail. Before, finish() ran at once and its failure, when the client won the race, failed the whole test.
     *
     * Nothing between the head and that finish may throw (see [h3MisdirectingServer]): respond() has sent the head when
     * it returns, so the writer's channel is not flushed here either.
     */
    private suspend fun answer421AfterTheClientDroppedIt(
        r: io.kuicksilver.http3.Http3ServerRequest,
        dropped: kotlinx.coroutines.CompletableDeferred<Unit>,
    ) {
        val w = r.respond(421)
        withTimeout(20.seconds) { dropped.await() }
        runCatching { w.finish() }
    }

    /**
     * The same stop answered with a final head other than a 421 (here a 200 whose body is still coming): the response
     * counts (RFC 9114 section 4.1), and the cancel the stop put off ends the application's channel as the head arrives,
     * while the response is still read, not only at the call's end: its writer is not held by a long response.
     */
    @Test fun h3StopThenAFinalHeadEndsTheStreamedBodyAtTheHead() {
        val rest = kotlinx.coroutines.CompletableDeferred<Unit>()
        h3StopOnAnotherOriginsConnection(
            answer = { r ->
                r.respond(200).apply {
                    output.writeFully("early".encodeToByteArray())
                    output.flush()
                    rest.await()
                    finish()
                }
            },
        ) { c, port, _ ->
            val body =
                io.ktor.utils.io
                    .ByteChannel()
            val writing = kotlinx.coroutines.CompletableDeferred<Throwable?>()
            kotlinx.coroutines.coroutineScope {
                val writer =
                    launch {
                        // the application's writer, waiting for room nobody makes: ended by the stop's cancel alone here
                        val failed =
                            runCatching {
                                body.writeFully(ByteArray(1 shl 20))
                                body.flush()
                            }.exceptionOrNull()
                        writing.complete(failed ?: body.closedCause)
                    }
                val r = c.preparePost("https://b.wild.test:$port/echo") { setBody(body) }
                r.execute { resp ->
                    assertEquals(HttpStatusCode.OK, resp.status)
                    // the response's body is still coming (the server waits for `rest`): the call is not over
                    val cause = kotlinx.coroutines.withTimeout(10.seconds) { writing.await() }
                    assertTrue(
                        generateSequence(cause) { it.cause }.any { it is io.kuicksilver.quic.QuicException.StreamError.Stopped },
                        "the channel ended with the stop: $cause",
                    )
                    rest.complete(Unit)
                    assertEquals("early", resp.bodyAsText())
                    assertEquals(1, resp.kuicksilverDiagnostics!!.attempts)
                }
                writer.join()
            }
        }
    }

    /**
     * A raw HTTP/3 server for a and b: on a's connection (the first) b's request is stopped (STOP_SENDING, H3_NO_ERROR)
     * before [answer] answers it; [answer] runs once the client met the stop. The hook
     * ([io.kuicksilver.http3.afterRequestHeadersForTest]) holds the client between writing b's head and flushing it until
     * the stop closed the stream's output, so the flush meets it: the order windows-jvm met. Any other POST (the repeat on
     * b's own connection) is echoed; [test] gets the client (a's connection up), the port and the repeat's arrival.
     */
    private fun h3StopOnAnotherOriginsConnection(
        answer: suspend (io.kuicksilver.http3.Http3ServerRequest) -> Unit,
        test: suspend (io.ktor.client.HttpClient, Int, kotlinx.coroutines.CompletableDeferred<Unit>) -> Unit,
    ) = h3Test {
        val tls =
            io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Server) {
                alpn = listOf("h3")
                identity = ClientFixtures.identity()
            }
        val ep =
            io.kuicksilver.http3.Http3Endpoint.bind(
                io.ktor.network.sockets
                    .InetSocketAddress("127.0.0.1", 0),
                io.kuicksilver.quic.QuicEndpointConfig
                    .Builder()
                    .apply {
                        server =
                            io.kuicksilver.quic.QuicServerConfig
                                .Builder(tls)
                                .build()
                    }.build(),
            )
        val repeatArrived = kotlinx.coroutines.CompletableDeferred<Unit>()
        val stopArrived = kotlinx.coroutines.CompletableDeferred<Unit>()
        val connections = AtomicInt(0)
        kotlinx.coroutines.coroutineScope {
            val serving =
                launch {
                    while (true) {
                        val conn = acceptUnlessCancelled { ep.accept() }
                        val first = connections.fetchAndAdd(1) == 0
                        launch {
                            while (true) {
                                val r = runCatching { conn.acceptRequest() }.getOrNull() ?: break
                                launch {
                                    if (first && r.authority.orEmpty().startsWith("b.")) {
                                        r.body.cancel(kotlinx.io.IOException("stop")) // STOP_SENDING, H3_NO_ERROR
                                        stopArrived.await()
                                        answer(r)
                                    } else if (r.method == "POST") {
                                        repeatArrived.complete(Unit)
                                        val text = r.body.readBuffer().readString()
                                        r.respond(200).apply {
                                            output.writeFully(text.encodeToByteArray())
                                            finish()
                                        }
                                    } else {
                                        r.respond(200).apply {
                                            output.writeFully("ok".encodeToByteArray())
                                            finish()
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    val port = ep.localAddress.port
                    assertEquals("ok", c.get("https://a.wild.test:$port/").bodyAsText())
                    val once =
                        kotlin.concurrent.atomics
                            .AtomicBoolean(true)
                    engine(c).h3.connectionsForTest().single().afterRequestHeadersForTest { stream ->
                        if (once.compareAndSet(true, false)) {
                            // until the STOP_SENDING closed the stream's output (no event marks that): the flush meets it
                            kotlinx.coroutines.withTimeout(10.seconds) {
                                while (stream.output.closedCause == null) kotlinx.coroutines.yield()
                            }
                            stopArrived.complete(Unit)
                        }
                    }
                    test(c, port, repeatArrived)
                }
            } finally {
                serving.cancel()
                ep.close()
            }
        }
    }

    /**
     * Another origin's connection filed under b by a concurrent request between b's own check and its look for candidates is
     * not taken unchecked: b runs its check on it (here it passes, the address is the same) and uses it; no connection of
     * b's own is set up.
     */
    @Test fun negative_h3AFilingMadeMeanwhileIsCheckedAgain() =
        h3Test {
            val (server, port) = h3Server()
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    val pool = engine(c).h3
                    c.h3("https://a.wild.test:$port/")
                    val a = pool.connectionsForTest().single()
                    val once = kotlin.concurrent.atomics.AtomicBoolean(true)
                    pool.beforeCandidatesForTest = { t ->
                        if (t.originHost == "b.wild.test" && once.compareAndSet(true, false)) {
                            pool.fileUnderForTest(
                                io.kuicksilver.ktor.client.h3
                                    .H3Target("a.wild.test", "a.wild.test", port),
                                t,
                            )
                        }
                    }
                    assertEquals("b.wild.test|HTTP/3", c.h3("https://b.wild.test:$port/"))
                    assertEquals(listOf(a), pool.connectionsForTest(), "b went on a's connection after its own check")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The race once more, later: b chose one connection (and checked it), and before b files it a concurrent request files
     * another origin's connection under b. b does not take that one unchecked, nor does it skip it: it goes round again and
     * checks it for itself. Here every connection belongs to one origin each (the server answers 421 to any name but its
     * SNI, so c ended on a connection of its own); b's first attempt goes on the re-checked filing (and gets its 421), so
     * the call takes two attempts. Had b skipped the filing, it would have connected on its own at once.
     *
     * Then with a filing that fails b's check: c's connection goes to another server, where b's name does not lead. b leaves
     * it, sends nothing there, and goes on the connection it chose.
     */
    @Test fun negative_h3AFilingMadeBeforeTheChosenOneIsFiledIsCheckedAgain() =
        h3Test {
            val elsewhere = AtomicInt(0)
            val (one, onePort) = h3Server()
            val (other, otherPort) =
                testServer {
                    routing {
                        get("/") {
                            if (call.request.host() == "b.wild.test") elsewhere.addAndFetch(1)
                            call.respondText("${call.request.host()}|${call.request.local.version}")
                        }
                    }
                }
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    val pool = engine(c).h3
                    c.h3("https://a.wild.test:$onePort/")
                    c.h3("https://c.wild.test:$otherPort/")
                    val both = pool.connectionsForTest().toSet()
                    assertEquals(2, both.size)
                    val chosen = ArrayList<String>()
                    pool.beforeFilingForTest = { t, origin ->
                        if (t.originHost == "b.wild.test") {
                            chosen += origin
                            if (chosen.size == 1) {
                                pool.fileUnderForTest(
                                    io.kuicksilver.ktor.client.h3
                                        .H3Target("c.wild.test", "c.wild.test", otherPort),
                                    t,
                                )
                            }
                        }
                    }
                    assertEquals("b.wild.test|HTTP/3", c.h3("https://b.wild.test:$onePort/"))
                    assertEquals(0, elsewhere.load(), "b went on a connection it had not checked")
                    assertEquals(listOf("a.wild.test", "a.wild.test"), chosen, "b chose again once the filing had failed its check")
                    assertEquals(both, pool.connectionsForTest().toSet(), "b went on a's connection")
                }
            } finally {
                one.stop(100, 500)
                other.stop(100, 500)
            }
            val (server, port) = h3Server(sni = true)
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    val pool = engine(c).h3
                    c.h3("https://a.wild.test:$port/")
                    assertEquals(2, c.get("https://c.wild.test:$port/").kuicksilverDiagnostics!!.attempts) // c: a 421, then its own
                    assertEquals(2, pool.connectionsForTest().size)
                    val once = kotlin.concurrent.atomics.AtomicBoolean(true)
                    pool.beforeFilingForTest = { t, chosen ->
                        if (t.originHost == "b.wild.test" && once.compareAndSet(true, false)) {
                            // whichever b chose, the other origin's connection is filed under b meanwhile
                            val other = if (chosen == "a.wild.test") "c.wild.test" else "a.wild.test"
                            pool.fileUnderForTest(
                                io.kuicksilver.ktor.client.h3
                                    .H3Target(other, other, port),
                                t,
                            )
                        }
                    }
                    val r = c.get("https://b.wild.test:$port/")
                    assertEquals(HttpStatusCode.OK, r.status)
                    assertFalse(once.load(), "the other origin's connection was filed under b meanwhile")
                    assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "b's first attempt went on the filing it checked again")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The same race when b resolves elsewhere: b's own check of the filing fails, so b never uses a's connection and
     * connects on its own (to ::1, where nothing listens: it fails).
     */
    @Test fun negative_h3AFilingMadeMeanwhileThatFailsTheCheckIsNotUsed() =
        h3Test {
            val asked = AtomicInt(0)
            val (server, port) =
                testServer {
                    routing {
                        get("/") {
                            if (call.request.host() == "b.wild.test") asked.addAndFetch(1)
                            call.respondText("${call.request.host()}|${call.request.local.version}")
                        }
                    }
                }
            try {
                val dns = MapDns(mapOf("b.wild.test" to listOf(IpAddress.parse("::1"))))
                client(dns = dns, discovery = Http3Discovery.H3Only, engine = { connectTimeout = 3.seconds }).use { c ->
                    val pool = engine(c).h3
                    c.h3("https://a.wild.test:$port/")
                    val once = kotlin.concurrent.atomics.AtomicBoolean(true)
                    pool.beforeCandidatesForTest = { t ->
                        if (t.originHost == "b.wild.test" && once.compareAndSet(true, false)) {
                            pool.fileUnderForTest(
                                io.kuicksilver.ktor.client.h3
                                    .H3Target("a.wild.test", "a.wild.test", port),
                                t,
                            )
                        }
                    }
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    assertEquals(0, asked.load(), "no request of b reached the server over a's connection")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Bounded: a filing that comes back before every round costs at most three rounds, after which it is not there for this
     * request (b then connects on its own), rather than holding b in the loop.
     */
    @Test fun negative_h3AFilingThatKeepsComingBackEndsAfterThreeRounds() =
        h3Test {
            val (server, port) = h3Server()
            try {
                val dns = MapDns(mapOf("b.wild.test" to listOf(IpAddress.parse("::1"))))
                client(dns = dns, discovery = Http3Discovery.H3Only, engine = { connectTimeout = 3.seconds }).use { c ->
                    val pool = engine(c).h3
                    c.h3("https://a.wild.test:$port/")
                    val rounds = AtomicInt(0)
                    pool.beforeCandidatesForTest = { t ->
                        if (t.originHost == "b.wild.test") {
                            rounds.addAndFetch(1)
                            pool.fileUnderForTest(
                                io.kuicksilver.ktor.client.h3
                                    .H3Target("a.wild.test", "a.wild.test", port),
                                t,
                            )
                        }
                    }
                    withTimeout(20.seconds) { assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") } }
                    assertEquals(3, rounds.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    private suspend fun h3EchoServer(arrived: kotlinx.coroutines.CompletableDeferred<Unit>? = null) =
        testServer(tls = { tls { sniSelector = { ServerTlsOverride(ClientFixtures.identity()) } } }) {
            routing {
                get("/") { call.respondText("${call.request.host()}|${call.request.local.version}") }
                post("/echo") {
                    arrived?.complete(Unit)
                    call.respondText("${call.request.host()}|${call.receiveText()}")
                }
            }
        }

    /**
     * The 421's decision races the old attempt's sender: the application writes its whole body exactly while the 421 is
     * handled. The sender either took a byte first (the body is consumed: RequestBodyConsumedException) or the channel was kept before it
     * could (the repeat sends all of it): never a repeat that lost the start of the body. Each order is forced in turn,
     * five rounds each, instead of hoping that free-running rounds reach both (under load the sender always won the race:
     * the write resumes it, and it ran during the hook's yield before the decision): the sender's side by waiting, in the
     * hook, until it took a byte; the decision's side by holding the sender at its gate before it takes one.
     *
     * The server ([h3MisdirectingServer]) answers 421 without stopping the request: the engine's own 421 comes with a
     * STOP_SENDING (H3_NO_ERROR, RFC 9114 section 4.1), and when that stop met the client's flush of the request's head
     * no sender was ever started (on a loaded runner the sender's side waited 10 s for a byte nobody would take). That
     * third order, where the body is repeated whole, is [h3AStopThatMetTheHeadsFlushLeavesABodyWrittenAtThe421Whole].
     */

    /**
     * The channel a 421 kept is the call's from the keep on: a call cancelled while the first attempt's sender is still
     * waited for (held at its gate past its cancellation, with a byte ready) cancels the application's channel, which no
     * repeat will read. Before, the hand-off to the repeat, and with it the release at the call's end, came after that wait.
     */
    @Test fun negative_h3ACallCancelledWhileThe421SenderIsJoinedEndsTheKeptChannel() =
        h3MisdirectingServer { port ->
            client(discovery = Http3Discovery.H3Only).use { c ->
                c.h3("https://a.wild.test:$port/")
                val body =
                    io.ktor.utils.io
                        .ByteChannel()
                body.writeStringUtf8("x") // content at once: the sender goes straight to its gate
                body.flush()
                val hold = kotlinx.coroutines.CompletableDeferred<Unit>()
                val decided = kotlinx.coroutines.CompletableDeferred<Unit>()
                val pool = engine(c).h3
                pool.beforeTakeForTest = { kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { hold.await() } }
                pool.misdirectedForTest = {
                    pool.beforeTakeForTest = null
                    decided.complete(Unit)
                }
                try {
                    kotlinx.coroutines.coroutineScope {
                        val call = launch { c.post("https://b.wild.test:$port/echo") { setBody(body) } }
                        decided.await()
                        // the next suspension of the call after the hook is the join of the held sender
                        call.cancel()
                        hold.complete(Unit)
                        call.join()
                    }
                    withTimeout(10.seconds) { while (body.closedCause == null) kotlinx.coroutines.yield() }
                } finally {
                    hold.complete(Unit)
                }
            }
        }

    @Test fun negative_h3ABodyWrittenAsThe421IsHandledIsRepeatedWholeOrNotAtAll() =
        h3MisdirectingServer { port ->
            val payload = (0 until 48 * 1024).map { 'a' + it % 26 }.joinToString("")
            for (senderFirst in listOf(true, false)) {
                repeat(5) { round ->
                    client(discovery = Http3Discovery.H3Only).use { c ->
                        c.h3("https://a.wild.test:$port/")
                        val body =
                            io.ktor.utils.io
                                .ByteChannel()
                        val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
                        val pool = engine(c).h3
                        // the decision first: the sender waits at its gate, which never opens before the decision
                        if (!senderFirst) pool.beforeTakeForTest = { gate.await() }
                        pool.misdirectedForTest = { mark ->
                            // the repeat's attempt is not held
                            pool.beforeTakeForTest = null
                            body.writeStringUtf8(payload)
                            body.flushAndClose()
                            // the sender first: the decision waits until it took a byte
                            if (senderFirst) withTimeout(10.seconds) { assertNotNull(assertNotNull(mark).touchedForTest).await() }
                        }
                        try {
                            val r = c.post("https://b.wild.test:$port/echo") { setBody(body) }
                            assertFalse(senderFirst, "round $round: a body the sender took from was repeated")
                            assertEquals(HttpStatusCode.OK, r.status)
                            assertEquals("b.wild.test|$payload", r.bodyAsText(), "the repeat sent the whole body")
                            assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the 421 and the repeat")
                        } catch (e: RequestBodyConsumedException) {
                            assertTrue(senderFirst, "round $round: a body kept before the sender took a byte failed: $e")
                        } finally {
                            gate.complete(Unit)
                        }
                    }
                }
            }
        }

    /**
     * The order behind "H3_NO_ERROR from Peer" in [negative_h3ABodyWrittenAsThe421IsHandledIsRepeatedWholeOrNotAtAll] (two
     * Windows CI runs; their traces name no origin, and forcing this order gives the same failure): the client took the
     * 421's head, found its body consumed and failed the call, and the test closed it, all before the raw server's handler
     * went on after respond(); the client's close (H3_NO_ERROR, RFC 9114 section 5.2) had ended the response's channel by
     * then. Forced here: the handler waits after the head until the server saw the client's close and the response's
     * channel ended with it. The handler still runs to its end, and the test passes: the call failed with RequestBodyConsumedException,
     * which is all the client is asked for. Before, the handler's flush of the response's channel threw the connection's
     * end into the test.
     */
    @Test fun h3AClientGoneAfterThe421sHeadDoesNotFailTheRawServer() {
        val seen = kotlinx.coroutines.CompletableDeferred<Throwable>()
        val ended = kotlinx.coroutines.CompletableDeferred<Unit>()
        h3MisdirectingServer(
            afterThe421sHead = { conn, w ->
                withTimeout(20.seconds) {
                    seen.complete(conn.closed.await())
                    // the connection's end cancels the response's pump, which ends the writer's channel with the connection's
                    // reason (no event marks that): from then on a write or flush of it throws that reason
                    while (!w.output.isClosedForWrite) kotlinx.coroutines.yield()
                }
            },
            the421Ended = { ended.complete(Unit) },
        ) { port ->
            client(discovery = Http3Discovery.H3Only).use { c ->
                c.h3("https://a.wild.test:$port/")
                val body =
                    io.ktor.utils.io
                        .ByteChannel()
                engine(c).h3.misdirectedForTest = { mark ->
                    body.writeStringUtf8("a streamed body")
                    body.flushAndClose()
                    // the sender takes a byte before the decision: the body is consumed, and the call fails without a repeat
                    withTimeout(10.seconds) { assertNotNull(assertNotNull(mark).touchedForTest).await() }
                }
                assertFailsWith<RequestBodyConsumedException> { c.post("https://b.wild.test:$port/echo") { setBody(body) } }
            }
            val end = withTimeout(20.seconds) { seen.await() }
            assertTrue(
                end is io.kuicksilver.http3.Http3Exception.Protocol &&
                    end.initiator == io.kuicksilver.quic.Initiator.Peer &&
                    end.streamId == null &&
                    end.h3Code == io.kuicksilver.http3.Http3ErrorCode.NO_ERROR,
                "the server saw the client's H3_NO_ERROR close of the connection: $end",
            )
            withTimeout(20.seconds) { ended.await() }
        }
    }

    /**
     * The order a loaded runner met: the engine's 421 and its STOP_SENDING (H3_NO_ERROR) come while the client flushes b's head on
     * a's connection ([h3StopOnAnotherOriginsConnection] holds the flush until the stop closed the stream's output), so no
     * sender is started; the application then writes its whole body while the 421 is handled. Not a byte was taken (no
     * sender took one, before or after the decision), so the repeat on b's own connection sends all of it (RFC 9110 section
     * 15.5.20) and the call does not fail with RequestBodyConsumedException.
     */
    @Test fun h3AStopThatMetTheHeadsFlushLeavesABodyWrittenAtThe421Whole() {
        val dropped = kotlinx.coroutines.CompletableDeferred<Unit>()
        h3StopOnAnotherOriginsConnection(
            answer = { r -> answer421AfterTheClientDroppedIt(r, dropped) },
        ) { c, port, _ ->
            val payload = (0 until 48 * 1024).map { 'a' + it % 26 }.joinToString("")
            val body =
                io.ktor.utils.io
                    .ByteChannel()
            val pool = engine(c).h3
            val marks =
                kotlin.concurrent.atomics
                    .AtomicReference<io.kuicksilver.ktor.client.h3.TouchedBody.Mark?>(null)
            pool.misdirectedForTest = { mark ->
                marks.store(mark)
                body.writeStringUtf8(payload)
                body.flushAndClose()
            }
            val left = AtomicInt(-1)
            pool.misdirectedSettledForTest = {
                left.store(it)
                dropped.complete(Unit)
            }
            val r = withTimeout(20.seconds) { c.post("https://b.wild.test:$port/echo") { setBody(body) } }
            assertEquals(HttpStatusCode.OK, r.status)
            assertEquals(payload, r.bodyAsText(), "the repeat sent the whole body")
            assertEquals(2, r.kuicksilverDiagnostics!!.attempts, "the 421 and the repeat")
            assertEquals(0, left.load(), "no reader of the first attempt was left")
            val mark = assertNotNull(marks.load(), "a streamed body has a mark")
            assertFalse(assertNotNull(mark.touchedForTest).isCompleted, "no sender took a byte of the first attempt's body")
        }
    }

    /**
     * A raw HTTP/3 server for the 421 body race. On a connection whose first request was for a, a request for b gets a 421
     * head at once, and the server then reads b's body to its end or the client's reset before it ends the response: no
     * STOP_SENDING comes before the client drops the 421, so the request's head never meets one and its sender always
     * starts. Any other POST (the repeat on b's own connection) is echoed as "host|body", any GET answered "ok". Runs
     * [test] with the server's port.
     *
     * respond() has sent the 421's head when it returns, and from the head on the client may be gone: it drops the answer,
     * fails or repeats the call, and the test closes it, which closes the connection with H3_NO_ERROR (RFC 9114 section
     * 5.2). That close ends the response's channel with the connection's reason, and whatever the handler does with the
     * response after the head then reports it: rightly so, and never a failure of the test, so nothing after the head may
     * throw here. Before, the handler flushed the writer's (empty) channel after respond(), and when the client's close
     * came first, that flush failed the whole test with "H3_NO_ERROR from Peer". [afterThe421sHead] runs between the head
     * and the rest ([h3AClientGoneAfterThe421sHeadDoesNotFailTheRawServer] holds the handler there until the client is
     * gone), [the421Ended] once the handler is through.
     */
    private fun h3MisdirectingServer(
        afterThe421sHead: suspend (io.kuicksilver.http3.Http3Connection, io.kuicksilver.http3.Http3ResponseWriter) -> Unit = { _, _ -> },
        the421Ended: () -> Unit = {},
        test: suspend (Int) -> Unit,
    ) = h3Test {
        val tls =
            io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Server) {
                alpn = listOf("h3")
                identity = ClientFixtures.identity()
            }
        val ep =
            io.kuicksilver.http3.Http3Endpoint.bind(
                io.ktor.network.sockets
                    .InetSocketAddress("127.0.0.1", 0),
                io.kuicksilver.quic.QuicEndpointConfig
                    .Builder()
                    .apply {
                        server =
                            io.kuicksilver.quic.QuicServerConfig
                                .Builder(tls)
                                .build()
                    }.build(),
            )
        kotlinx.coroutines.coroutineScope {
            val serving =
                launch {
                    while (true) {
                        val conn = acceptUnlessCancelled { ep.accept() }
                        launch {
                            var firstHost: String? = null
                            while (true) {
                                val r = runCatching { conn.acceptRequest() }.getOrNull() ?: break
                                val host = r.authority.orEmpty().substringBefore(':')
                                if (firstHost == null) firstHost = host
                                val misdirected = firstHost == "a.wild.test" && host == "b.wild.test"
                                launch {
                                    when {
                                        misdirected -> {
                                            // the head is out once respond() returned: no flush of the writer's
                                            // channel, which fails once the client closed the connection
                                            val w = r.respond(421)
                                            afterThe421sHead(conn, w)
                                            runCatching { r.body.readBuffer() }
                                            runCatching { w.finish() }
                                            the421Ended()
                                        }

                                        r.method == "POST" -> {
                                            val text = r.body.readBuffer().readString()
                                            r.respond(200).apply {
                                                output.writeFully("$host|$text".encodeToByteArray())
                                                finish()
                                            }
                                        }

                                        else -> {
                                            r.respond(200).apply {
                                                output.writeFully("ok".encodeToByteArray())
                                                finish()
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            try {
                test(ep.localAddress.port)
            } finally {
                serving.cancel()
                ep.close()
            }
        }
    }

    /** A content that opens a new channel per readFrom() (as a file's does): the channels it opened. */
    private class FreshChannels : io.ktor.http.content.OutgoingContent.ReadChannelContent() {
        val made = kotlin.concurrent.atomics.AtomicReference(emptyList<io.ktor.utils.io.ByteChannel>())

        override fun readFrom(): io.ktor.utils.io.ByteReadChannel =
            io.ktor.utils.io.ByteChannel().also { ch ->
                while (true) {
                    val l = made.load()
                    if (made.compareAndSet(l, l + ch)) break
                }
            }
    }

    /**
     * The repeat after a 421 sends the very channel the first attempt kept untouched: a content that opens a new channel per
     * readFrom() is not asked again, so no channel of it is left open behind the call.
     */
    @Test fun h3TheRepeatTakesTheKeptChannel() =
        h3Test {
            val arrived = kotlinx.coroutines.CompletableDeferred<Unit>()
            val (server, port) = h3EchoServer(arrived)
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val content = FreshChannels()
                    kotlinx.coroutines.coroutineScope {
                        val writer =
                            launch {
                                arrived.await()
                                val ch = content.made.load().last()
                                ch.writeStringUtf8("from a file")
                                ch.flushAndClose()
                            }
                        val r = c.post("https://b.wild.test:$port/echo") { setBody(content) }
                        assertEquals("b.wild.test|from a file", r.bodyAsText())
                        assertEquals(2, r.kuicksilverDiagnostics!!.attempts)
                        writer.join()
                    }
                    assertEquals(1, content.made.load().size, "readFrom() was called once: the repeat took the kept channel")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A repeat that goes over TCP (HTTP/1.1, or HTTP/2's body source) sends the kept channel too: a content that opens a new
     * channel per readFrom() is not opened again. The TCP writers are driven directly with a request that carries a kept
     * channel, as the engine hands it over after a 421 over HTTP/3.
     */
    @Test fun aRepeatOverTcpTakesTheKeptChannel() =
        kotlinx.coroutines.test.runTest {
            fun request(content: FreshChannels) =
                HttpRequestBuilder()
                    .apply {
                        url.takeFrom("https://b.wild.test/echo")
                        method = io.ktor.http.HttpMethod.Post
                        setBody(content)
                    }.build()
            // HTTP/1.1: the body as chunks
            val h1 = FreshChannels()
            val data = request(h1)
            data.attributes.put(io.kuicksilver.ktor.client.h3.KeptRequestBodyKey, keptWith("kept body"))
            val wire =
                io.ktor.utils.io
                    .ByteChannel()
            io.kuicksilver.ktor.client.h1
                .writeBody(data, wire, coroutineContext)
            wire.flushAndClose()
            assertTrue("kept body" in wire.readBuffer().readString())
            assertEquals(0, h1.made.load().size, "readFrom() was not called again")
            // HTTP/2 (and HTTP/3): the body source
            val h2 = FreshChannels()
            val source =
                io.kuicksilver.ktor.client.h3.H3Pool.bodyChannel(
                    h2,
                    coroutineContext,
                    keptWith("kept body"),
                )!!
            assertEquals("kept body", source.readBuffer().readString())
            assertEquals(0, h2.made.load().size)
        }

    private suspend fun keptWith(text: String): io.kuicksilver.ktor.client.h3.KeptRequestBody {
        val ch =
            io.ktor.utils.io
                .ByteChannel()
        ch.writeStringUtf8(text)
        ch.flushAndClose()
        return io.kuicksilver.ktor.client.h3
            .KeptRequestBody(ch)
    }

    /** A call that ends before its repeat took the kept channel (b's own handshake is refused) cancels that channel. */
    @Test fun negative_aKeptChannelIsCancelledWhenTheCallEndsBeforeTheRepeat() =
        h3Test {
            val (server, port) = h3EchoServer()
            try {
                val sw = Switchable()
                client(discovery = Http3Discovery.H3Only, engine = { tls { trust = sw.trust } }).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    engine(c).h3.misdirectedForTest = { sw.refusedHosts = setOf("b.wild.test") }
                    val content = FreshChannels()
                    assertFailsWith<Throwable> { c.post("https://b.wild.test:$port/echo") { setBody(content) } }
                    val first = content.made.load().first()
                    withTimeout(10.seconds) { while (first.closedCause == null) kotlinx.coroutines.yield() }
                    assertEquals(1, content.made.load().size)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The H3 counterpart of the revoked-certificate test: a's connection is retired under every key. */
    @Test fun negative_h3ARevokedCertificateRetiresTheConnection() =
        h3Test {
            val (server, port) = h3Server()
            try {
                val sw = Switchable()
                val log = RecordingLogger()
                client(discovery = Http3Discovery.H3Only, engine = {
                    tls { trust = sw.trust }
                    observability { logger = log }
                }).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val a = engine(c).h3.connectionsForTest().single()
                    sw.revoked = true
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    assertTrue(log.lines.any { "no longer passes" in it && "Revoked" in it }, "${log.lines}")
                    sw.revoked = false
                    c.h3("https://a.wild.test:$port/")
                    assertTrue(a !in engine(c).h3.connectionsForTest(), "a's next request went on a new connection")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** And a refusal of b alone leaves a's HTTP/3 connection in place. */
    @Test fun negative_h3ARefusalOfTheNewHostAloneKeepsTheConnection() =
        h3Test {
            val (server, port) = h3Server()
            try {
                val sw = Switchable()
                client(discovery = Http3Discovery.H3Only, engine = { tls { trust = sw.trust } }).use { c ->
                    c.h3("https://a.wild.test:$port/")
                    val a = engine(c).h3.connectionsForTest().single()
                    sw.refusedHosts = setOf("b.wild.test")
                    assertFailsWith<Throwable> { c.get("https://b.wild.test:$port/") }
                    c.h3("https://a.wild.test:$port/")
                    assertTrue(a in engine(c).h3.connectionsForTest())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A 0-RTT connection's server is not authenticated until its handshake completes: no other origin goes on it before. The
     * resumed connection's replies are held back 1.5 s, and b asks while a's request holds it, still in its handshake.
     */
    @Test fun negative_h3AZeroRttConnectionCarriesNoOtherOrigin() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { earlyData { enabled = true } } }) {
                    routing { get("/") { call.respondText("${call.request.host()}|${call.request.local.version}") } }
                }
            val ios = FaultyIos()
            try {
                client(discovery = Http3Discovery.H3Only, engine = {
                    http3 {
                        earlyData { enabled = true }
                        endpointIoForTest = { local -> ios.open(local) }
                    }
                }).use { c ->
                    val engine = engine(c)
                    c.h3("https://a.wild.test:$port/")
                    c.h3("https://a.wild.test:$port/") // the ticket arrived meanwhile
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    ios.delayReceived(1500.milliseconds)
                    val armed = kotlin.concurrent.atomics.AtomicBoolean(true)
                    var early: Boolean? = null
                    var b: String? = null
                    engine.h3.afterAcquireForTest = {
                        if (armed.compareAndSet(true, false)) {
                            early = engine.h3
                                .connectionsForTest()
                                .singleOrNull()
                                ?.quic
                                ?.isHandshakeComplete == false
                            b = c.get("https://b.wild.test:$port/").bodyAsText()
                        }
                    }
                    assertEquals("a.wild.test|HTTP/3", c.h3("https://a.wild.test:$port/"))
                    assertEquals(true, early, "b asked while a's resumed connection was still in its handshake")
                    assertEquals("b.wild.test|HTTP/3", b)
                    assertEquals(0, engine.h3.sharedForTest.load())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A WebTransport session takes a connection of its own origin, never another origin's (WebTransport-capable or not). */
    @Test fun negative_webTransportNeverCoalesces() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing { webTransport("/wt") { it.closed.await() } }
                }
            try {
                client(discovery = Http3Discovery.H3Only).use { c ->
                    val a = c.webTransport("https://a.wild.test:$port/wt")
                    val b = c.webTransport("https://b.wild.test:$port/wt")
                    assertEquals(0, engine(c).h3.sharedForTest.load())
                    assertEquals(2, engine(c).h3.connectionsForProbe())
                    a.close()
                    b.close()
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    // ---- the checks on their own ----

    /** The gate: on, https, direct, no WebSocket, not the repeat of a 421'd attempt. */
    @Test fun negative_onlyDirectHttpsRequestsMayCoalesce() {
        val on = KuicksilverEngineConfig().apply { pool { coalescing = true } }

        fun data(
            url: String,
            block: HttpRequestBuilder.() -> Unit = {},
        ) = HttpRequestBuilder()
            .apply {
                this.url.takeFrom(url)
                block()
            }.build()
        assertTrue(on.mayCoalesce(data("https://b.wild.test/"), viaProxy = false))
        assertFalse(KuicksilverEngineConfig().mayCoalesce(data("https://b.wild.test/"), viaProxy = false))
        assertFalse(on.mayCoalesce(data("http://b.wild.test/"), viaProxy = false))
        assertFalse(on.mayCoalesce(data("https://b.wild.test/"), viaProxy = true))
        assertFalse(on.mayCoalesce(data("https://b.wild.test/") { attributes.put(NoCoalescingKey, Unit) }, viaProxy = false))
        @OptIn(io.ktor.utils.io.InternalAPI::class)
        val ws =
            data("wss://b.wild.test/") {
                attributes.put(
                    io.ktor.client.plugins.websocket.WEBSOCKETS_KEY,
                    io.ktor.client.plugins.websocket
                        .WebSockets(),
                )
            }
        assertFalse(on.mayCoalesce(ws, viaProxy = false))
        // trusts that do not name the host, or learn keys per name
        for (t in listOf(
            TrustConfig.Tofu(tofuStore()),
            TrustConfig.ExpectedName("server.test", ClientFixtures.trust),
            TrustConfig.Pinned(setOf(Certificate(TestCerts.server).spkiSha256), base = TrustConfig.ExpectedName("server.test")),
        )) {
            val config =
                KuicksilverEngineConfig().apply {
                    pool { coalescing = true }
                    tls { trust = t }
                }
            assertFalse(config.mayCoalesce(data("https://b.wild.test/"), viaProxy = false), "$t")
        }
    }

    /** A 421 is final for the connection: an acceptance that a check finishes afterwards never undoes it. */
    @Test fun negative_aRefusalIsNeverUndone() {
        val hosts = CoalescedHosts()
        hosts.record("b.wild.test", accepted = false)
        hosts.record("b.wild.test", accepted = true)
        assertEquals(false, hosts.verdict("b.wild.test"))
        assertFalse(hosts.anyAccepted())
        hosts.record("c.wild.test", accepted = true)
        assertEquals(true, hosts.verdict("c.wild.test"))
        repeat(300) { hosts.record("h$it.wild.test", accepted = true) }
        assertEquals(null, hosts.verdict("c.wild.test"), "bounded: the oldest acceptances are forgotten (and checked again)")
        assertTrue(hosts.anyAccepted(), "the connection carried another origin once, whatever the bound forgot")
        // one host however it is written: case and a trailing dot change nothing (RFC 9525 section 6.3)
        assertEquals(false, hosts.verdict("B.Wild.Test."))
        assertEquals(false, hosts.verdict("b.wild.test"), "a refusal is not forgotten with the bound")
    }

    /**
     * The refusals a connection keeps are bounded too, and never forgotten: past the bound the connection refuses every
     * host it holds no acceptance for, so a flood of hosts can neither grow the set nor make an old refusal fall out.
     */
    @Test fun negative_tooManyRefusalsRefuseEveryNewHost() {
        val hosts = CoalescedHosts()
        hosts.record("kept.wild.test", accepted = true)
        repeat(CoalescedHosts.MAX_REFUSED) { hosts.record("r$it.wild.test", accepted = false) }
        assertEquals(null, hosts.verdict("new.wild.test"), "at the bound, an unknown host is still checked")
        hosts.record("one-more.wild.test", accepted = false)
        assertEquals(false, hosts.verdict("one-more.wild.test"))
        assertEquals(false, hosts.verdict("new.wild.test"), "past the bound, every unknown host is refused")
        assertEquals(false, hosts.verdict("r0.wild.test"), "the old refusals stay")
        assertEquals(true, hosts.verdict("kept.wild.test"), "an acceptance it holds still stands")
        hosts.record("new.wild.test", accepted = true)
        assertEquals(false, hosts.verdict("new.wild.test"), "and no new host is accepted")
    }

    /**
     * [checkCoalescing] on its own, under a trust that counts its verifications: the address first (no verification when it
     * does not match), then the certificate once per connection and host; an expired certificate (which fails for the
     * connection's own origin too) retires the connection (RFC 9114 section 3.3), a name it does not carry only refuses the
     * host, a refusal of the new host alone too, and a Tofu trust never retires.
     */
    @Test fun negative_theChecksInOrder() =
        runBlocking {
            val verified = AtomicInt(0)
            val sw = Switchable()
            val config =
                KuicksilverEngineConfig().apply {
                    tls {
                        trust =
                            TrustConfig.Custom { chain, name, _ ->
                                verified.addAndFetch(1)
                                when {
                                    name == "a.wild.test" && name in sw.refusedHosts -> VerifyResult.Rejected(sw.ownReason)
                                    name in sw.refusedHosts -> VerifyResult.Rejected(io.kuicksilver.tls.VerifyReason.Revoked)
                                    else -> VerifyResult.Accepted(chain)
                                }
                            }
                    }
                    network { dns = MapDns(mapOf("far.wild.test" to listOf(IpAddress.parse("127.0.0.2")))) }
                }
            val chain = listOf(Certificate(TestCerts.server))
            val here = Destination(byteArrayOf(127, 0, 0, 1), 443, 0)

            fun peer(
                c: List<Certificate> = chain,
                own: String = "a.wild.test",
            ) = CoalescingPeer(own, here, c, 0L, false, CoalescedHosts())
            val p = peer()
            val dns = config.newRequestDns()
            val alpn = listOf("h2", "http/1.1")
            assertEquals(Coalesce.No, config.checkCoalescing(p, "far.wild.test", 443, dns, alpn))
            assertEquals(0, verified.load(), "no verification for another address")
            assertEquals(Coalesce.No, config.checkCoalescing(p, "b.wild.test", 8443, dns, alpn), "another port")
            assertEquals(Coalesce.Yes, config.checkCoalescing(p, "b.wild.test", 443, dns, alpn))
            assertEquals(Coalesce.Yes, config.checkCoalescing(p, "B.wild.test.", 443, dns, alpn), "the same host, written otherwise")
            assertEquals(1, verified.load(), "once per connection and host")
            assertEquals(Coalesce.No, config.checkCoalescing(p, "other.test", 443, dns, alpn))
            assertEquals(Coalesce.No, config.checkCoalescing(peer(emptyList()), "c.wild.test", 443, dns, alpn))
            // the new host's own refusal: its origin's check passes, the connection stays
            sw.refusedHosts = setOf("e.wild.test")
            val retired = ArrayList<Pair<io.kuicksilver.tls.VerifyReason, io.kuicksilver.tls.VerifyReason>>()
            assertEquals(
                Coalesce.No,
                config.checkCoalescing(p, "e.wild.test", 443, dns, alpn) { own, forHost -> retired += own to forHost },
            )
            assertTrue(retired.isEmpty())
            // a refusal that holds for the connection's own origin too retires it, and says why
            sw.refusedHosts = setOf("f.wild.test", "a.wild.test")
            sw.ownReason = io.kuicksilver.tls.VerifyReason.Expired
            assertEquals(
                Coalesce.Retire,
                config.checkCoalescing(p, "f.wild.test", 443, dns, alpn) { own, forHost ->
                    retired +=
                        own to forHost
                },
            )
            // the reason it is retired is its own origin's; the new host's comes with it
            assertEquals(
                listOf<Pair<io.kuicksilver.tls.VerifyReason, io.kuicksilver.tls.VerifyReason>>(
                    io.kuicksilver.tls.VerifyReason.Expired to io.kuicksilver.tls.VerifyReason.Revoked,
                ),
                retired.toList(),
            )
            // once per connection: another host that meets the same retires it again, without a second line
            sw.refusedHosts = sw.refusedHosts + "g.wild.test"
            assertEquals(
                Coalesce.Retire,
                config.checkCoalescing(p, "g.wild.test", 443, dns, alpn) { own, forHost ->
                    retired +=
                        own to forHost
                },
            )
            assertEquals(1, retired.size)
            val expired = listOf(Certificate(TestCerts.expired))
            val anchored =
                KuicksilverEngineConfig().apply {
                    tls { trust = ClientFixtures.trust }
                    network { this.dns = MapDns() }
                }
            assertEquals(
                Coalesce.Retire,
                anchored.checkCoalescing(peer(expired, own = "server.test"), "server.test", 443, anchored.newRequestDns(), alpn),
            )
            // under Tofu nothing is coalesced, and a's connection is never retired for it
            val tofu =
                KuicksilverEngineConfig().apply {
                    tls { trust = TrustConfig.Tofu(tofuStore()) }
                    network { this.dns = MapDns() }
                }
            assertEquals(Coalesce.No, tofu.checkCoalescing(peer(expired), "b.wild.test", 443, tofu.newRequestDns(), alpn))
            // a host refused on the connection stays refused (no lookup, no verification)
            p.hosts.record("d.wild.test", accepted = false)
            val before = verified.load()
            assertEquals(Coalesce.No, config.checkCoalescing(p, "d.wild.test", 443, dns, alpn))
            assertEquals(before, verified.load())
        }

    /**
     * RFC 9113 section 9.1.1: a coalesced request "MUST satisfy any checks that the client would perform when forming a new
     * TLS connection for the host in the URI", the version included. A host with an ECH configuration gets TLS 1.3-only
     * connections (RFC 9849 section 6.1), so a connection that negotiated TLS 1.2 never carries it, whatever its certificate
     * says; a TLS 1.3 one does, and the TLS 1.2 one still carries a host without ECH.
     */
    @Test fun negative_aTls12ConnectionNeverCarriesAnEchHost() =
        runBlocking {
            val body =
                EchTestKeys.A
                    .substringAfter("-----BEGIN ECHCONFIG-----")
                    .substringBefore("-----END ECHCONFIG-----")
            val list =
                io.kuicksilver.tls.EchConfigList
                    .parseBase64(body.lines().joinToString(""))
            val config =
                KuicksilverEngineConfig().apply {
                    tls {
                        trust = TrustConfig.Custom { chain, _, _ -> VerifyResult.Accepted(chain) }
                        ech { configLists = mapOf("b.wild.test" to list) }
                    }
                    network { dns = MapDns() }
                }
            val here = Destination(byteArrayOf(127, 0, 0, 1), 443, 0)
            val chain = listOf(Certificate(TestCerts.server))
            val alpn = listOf("h2", "http/1.1")

            fun peer(v: io.kuicksilver.tls.TlsVersion) = CoalescingPeer("a.wild.test", here, chain, 0L, false, CoalescedHosts(), v)
            val tls12 = peer(io.kuicksilver.tls.TlsVersion.Tls12)
            assertEquals(Coalesce.No, config.checkCoalescing(tls12, "b.wild.test", 443, config.newRequestDns(), alpn))
            assertEquals(Coalesce.Yes, config.checkCoalescing(tls12, "c.wild.test", 443, config.newRequestDns(), alpn), "no ECH")
            val tls13 = peer(io.kuicksilver.tls.TlsVersion.Tls13)
            assertEquals(Coalesce.Yes, config.checkCoalescing(tls13, "b.wild.test", 443, config.newRequestDns(), alpn))
            // a TLS 1.2 connection that accepted the host before it got ECH: the version is checked every time
            tls12.hosts.record("d.wild.test", accepted = true)
            val later =
                KuicksilverEngineConfig().apply {
                    tls {
                        trust = TrustConfig.Custom { c, _, _ -> VerifyResult.Accepted(c) }
                        ech { configLists = mapOf("d.wild.test" to list) }
                    }
                    network { dns = MapDns() }
                }
            assertEquals(Coalesce.No, later.checkCoalescing(tls12, "d.wild.test", 443, later.newRequestDns(), alpn))
            // an HTTPS record's endpoint with `ech` (RFC 9848; no configured list): the request reaches it through the endpoint's
            // view of its resolution (connectTo), whose route is the endpoint's, so its connections are TLS 1.3 only too
            val plain =
                KuicksilverEngineConfig().apply {
                    tls { trust = TrustConfig.Custom { c, _, _ -> VerifyResult.Accepted(c) } }
                    network { dns = MapDns() }
                }
            val endpoint = plain.newRequestDns().connectTo("e.wild.test", 443, EchRoute(list))
            assertEquals(Coalesce.No, plain.checkCoalescing(tls12, "e.wild.test", 443, endpoint, alpn), "the record's ECH")
            val noEch = plain.newRequestDns().connectTo("e.wild.test", 443, null)
            assertEquals(Coalesce.Yes, plain.checkCoalescing(tls12, "e.wild.test", 443, noEch, alpn), "an endpoint without ech")
            assertEquals(Coalesce.Yes, plain.checkCoalescing(tls13, "e.wild.test", 443, endpoint, alpn), "a TLS 1.3 connection")
            // the secure-disable retry of an ECH route (no configuration left) stays TLS 1.3 only too
            val route = EchRoute(list)
            assertNotNull(route.rejected(route.offer, TlsException.EchRejected(null)))
            val disabled = plain.newRequestDns().connectTo("f.wild.test", 443, route)
            assertEquals(Coalesce.No, plain.checkCoalescing(tls12, "f.wild.test", 443, disabled, alpn), "the ECH retry")
        }

    /**
     * A refusal is checked against the connection's own origin too, whose name stays hidden from the verifier's network
     * requests (RFC 9849 section 10.7) when that origin has a configured ECH list, whatever the request's own endpoint, a
     * record of another host, offers by now. Without one it is not hidden because the other host is: its name went out in the
     * clear, and a verifier kept from the network would refuse a chain it accepted before, which retires a good connection.
     */
    @Test fun negative_theOwnOriginsConfiguredListHidesItsName() =
        runBlocking {
            val body =
                EchTestKeys.A
                    .substringAfter("-----BEGIN ECHCONFIG-----")
                    .substringBefore("-----END ECHCONFIG-----")
            val list =
                io.kuicksilver.tls.EchConfigList
                    .parseBase64(body.lines().joinToString(""))
            val hidden = HashMap<String?, Boolean>()
            val verifier =
                object : io.kuicksilver.tls.CertificateVerifier {
                    override suspend fun verify(
                        chain: List<Certificate>,
                        serverName: String?,
                        role: io.kuicksilver.tls.TlsRole,
                    ) = error("called with a context")

                    override suspend fun verify(
                        chain: List<Certificate>,
                        serverName: String?,
                        role: io.kuicksilver.tls.TlsRole,
                        context: io.kuicksilver.tls.VerificationContext,
                    ): VerifyResult {
                        hidden[serverName] = context.hiddenName
                        if (serverName == "a.wild.test") return VerifyResult.Accepted(chain)
                        return VerifyResult.Rejected(io.kuicksilver.tls.VerifyReason.Revoked)
                    }
                }

            fun config(ownEntry: Boolean) =
                KuicksilverEngineConfig().apply {
                    tls {
                        trust = TrustConfig.Custom(verifier)
                        if (ownEntry) ech { configLists = mapOf("a.wild.test" to list) }
                    }
                    network { dns = MapDns() }
                }
            val here = Destination(byteArrayOf(127, 0, 0, 1), 443, 0)

            suspend fun check(
                ownEntry: Boolean,
                route: EchRoute,
            ): Map<String?, Boolean> {
                hidden.clear()
                val config = config(ownEntry)
                val peer = CoalescingPeer("a.wild.test", here, listOf(Certificate(TestCerts.server)), 0L, false, CoalescedHosts())
                val view = config.newRequestDns().connectTo("b.wild.test", 443, route)
                assertEquals(Coalesce.No, config.checkCoalescing(peer, "b.wild.test", 443, view, listOf("h2", "http/1.1")))
                return hidden.toMap()
            }
            // the other host's endpoint has turned ECH off for this request
            val off = EchRoute(list)
            assertNotNull(off.rejected(off.offer, TlsException.EchRejected(null)))
            assertEquals(mapOf<String?, Boolean>("b.wild.test" to false, "a.wild.test" to true), check(ownEntry = true, off))
            assertEquals(mapOf<String?, Boolean>("b.wild.test" to true, "a.wild.test" to false), check(ownEntry = false, EchRoute(list)))
        }

    /**
     * RFC 9849 section 10.7: a host whose own connection would offer ECH stays hidden from the verifier's network requests when
     * it is checked for another origin's connection, whether its configuration is its HTTPS record's or a `configLists` entry,
     * over HTTP/3 as over TCP. One without either is not hidden.
     */
    @Test fun negative_anEchHostStaysHiddenInTheCoalescingCheck() =
        h3Test {
            val body =
                EchTestKeys.A
                    .substringAfter("-----BEGIN ECHCONFIG-----")
                    .substringBefore("-----END ECHCONFIG-----")
            val list =
                io.kuicksilver.tls.EchConfigList
                    .parseBase64(body.lines().joinToString(""))

            suspend fun hiddenAtTheCheck(
                overHttp3: Boolean,
                record: Boolean,
                recordEch: ByteArray?,
                entry: Boolean,
            ): Boolean? {
                val hidden = kotlin.concurrent.atomics.AtomicReference<Boolean?>(null)
                val verifier =
                    object : io.kuicksilver.tls.CertificateVerifier {
                        override suspend fun verify(
                            chain: List<Certificate>,
                            serverName: String?,
                            role: io.kuicksilver.tls.TlsRole,
                        ) = error("called with a context")

                        override suspend fun verify(
                            chain: List<Certificate>,
                            serverName: String?,
                            role: io.kuicksilver.tls.TlsRole,
                            context: io.kuicksilver.tls.VerificationContext,
                        ): VerifyResult {
                            if (serverName == "b.wild.test") hidden.store(context.hiddenName)
                            return VerifyResult.Accepted(chain)
                        }
                    }
                val (server, port) = if (overHttp3) h3Server() else h2Server()
                try {
                    client(discovery = if (overHttp3) Http3Discovery.H3Only else Http3Discovery.Auto, engine = {
                        tls {
                            trust = TrustConfig.Custom(verifier)
                            if (entry) ech { configLists = mapOf("b.wild.test" to list) }
                        }
                        network {
                            httpsRecords =
                                HttpsRecordsForTest { n ->
                                    if (!record || n != "_$port._https.b.wild.test") {
                                        emptyList()
                                    } else {
                                        val alpn = listOf(if (overHttp3) "h3" else "h2")
                                        listOf(
                                            io.kuicksilver.ktor.client.dns
                                                .SvcbRecord(
                                                    1,
                                                    "b.wild.test",
                                                    alpn,
                                                    true,
                                                    null,
                                                    emptyList(),
                                                    emptyList(),
                                                    300,
                                                    n,
                                                    recordEch,
                                                ),
                                        )
                                    }
                                }
                        }
                    }).use { c ->
                        val version = if (overHttp3) HttpProtocolVersion.HTTP_3_0 else HttpProtocolVersion.HTTP_2_0
                        for (host in listOf("a.wild.test", "b.wild.test")) assertEquals(version, c.get("https://$host:$port/").version)
                        val connections = if (overHttp3) engine(c).h3.connectionsForTest().size else engine(c).h1.h2.connectionCount
                        assertEquals(1, connections, "b coalesced onto a's connection")
                    }
                } finally {
                    server.stop(100, 500)
                }
                return hidden.load()
            }
            val seen = LinkedHashMap<String, Boolean?>()
            for (h3 in listOf(false, true)) {
                val over = if (h3) "HTTP/3" else "TCP"
                seen["$over, a record with ech"] = hiddenAtTheCheck(h3, record = true, recordEch = list.bytes, entry = false)
                seen["$over, a record without ech"] = hiddenAtTheCheck(h3, record = true, recordEch = null, entry = false)
                seen["$over, an entry"] = hiddenAtTheCheck(h3, record = false, recordEch = null, entry = true)
                seen["$over, a record with ech and an entry"] = hiddenAtTheCheck(h3, record = true, recordEch = list.bytes, entry = true)
                seen["$over, neither"] = hiddenAtTheCheck(h3, record = false, recordEch = null, entry = false)
            }
            assertEquals(
                seen.keys.associateWith<String, Boolean?> { it.endsWith("with ech") || it.endsWith("an entry") },
                seen.toMap(),
            )
        }
}
