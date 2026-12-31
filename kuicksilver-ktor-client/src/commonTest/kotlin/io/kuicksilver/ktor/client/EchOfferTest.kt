// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import io.kuicksilver.http3.UdpProxy
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.server.connectUdp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.EchConfigList
import io.kuicksilver.tls.EchKey
import io.kuicksilver.tls.EchServerKeys
import io.kuicksilver.tls.TlsIdentity
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * What a connection offers for ECH when the origin has HTTPS records, a `configLists` entry, or both (RFC 9849 section 6.1,
 * RFC 9848 section 5.1). The server holds key B only and logs the server name of every ClientHello it handles: an offer of
 * the configured list A shows as its public_name first (the server rejects it) and then the inner name of the retry, and a
 * ClientHello without an offer as the origin's name alone.
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class EchOfferTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun parse(pem: String): EchConfigList {
        val body = pem.substringAfter("-----BEGIN ECHCONFIG-----").substringBefore("-----END ECHCONFIG-----")
        return EchConfigList.parseBase64(body.lines().joinToString(""))
    }

    private val listA by lazy { parse(EchTestKeys.A) }
    private val listB by lazy { parse(EchTestKeys.B) }

    /** A list whose one ECHConfig has a version this client does not know. */
    private val otherVersion
        get() =
            listA.bytes.also {
                it[2] = 0xfe.toByte()
                it[3] = 0x0c
            }

    /** A list whose one ECHConfig has a KEM nobody has. */
    private val otherKem
        get() =
            listA.bytes.also {
                it[7] = 0x7f
                it[8] = 0x7f
            }

    private val offered = listOf<String?>(EchTestKeys.PUBLIC_NAME, "server.test")

    /** `gone.test` has no address; every other name is this host. */
    private val resolver: suspend (String, Int) -> List<TcpAddress> = { h, p ->
        if (h == "gone.test") emptyList() else listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p))
    }

    private fun rec(
        target: String,
        vararg alpn: String,
        ech: ByteArray?,
        priority: Int = 1,
        port: Int? = null,
    ): (String) -> SvcbRecord = { SvcbRecord(priority, target, alpn.toList(), true, port, emptyList(), emptyList(), 300, it, ech) }

    private fun KuicksilverEngineConfig.offers(list: EchConfigList) = tls { ech { configLists = mapOf("server.test" to list) } }

    private suspend fun ok(
        c: HttpClient,
        port: Int,
        version: HttpProtocolVersion,
    ) {
        val r = c.get("https://server.test:$port/")
        assertEquals("ok", r.bodyAsText())
        assertEquals(version, r.version)
    }

    /**
     * The names a server with key B ([keys]) sees while [use] runs on a client whose origin `server.test` has [records]
     * ([altRecords]: the records of `alt.test`, the authority of a cached `Alt-Svc` entry when they are given). The records'
     * query of a host in [stalled] is never answered. Over QUIC the server takes this client only ([own]).
     */
    private suspend fun names(
        records: List<(String) -> SvcbRecord>,
        discovery: Http3Discovery = Http3Discovery.Auto,
        altRecords: List<(String) -> SvcbRecord>? = null,
        private: Boolean = false,
        secure: Boolean = false,
        stalled: Set<String> = emptySet(),
        // null: a server without ECH
        keys: EchServerKeys? = EchServerKeys(listOf(EchKey(EchTestKeys.B))),
        engine: KuicksilverEngineConfig.() -> Unit = {},
        own: OwnSockets = OwnSockets(),
        use: suspend (HttpClient, Int) -> Unit,
    ): List<String?> {
        val names = Names()
        val (server, port) = echServer(keys, names, webTransport = true, webSocket = true, admission = own.admission)
        try {
            testClient(discovery, engine = {
                resolverForTest = resolver
                connectTimeout = 20.seconds
                http3 { endpointIoForTest = own::open }
                network {
                    httpsRecords =
                        HttpsRecordsForTest(secure = secure, private = private) { n ->
                            if (stalled.any { n.endsWith("._https.$it") }) awaitCancellation()
                            when (n) {
                                "_$port._https.server.test" -> records.map { it(n) }
                                "_$port._https.alt.test" -> altRecords.orEmpty().map { it(n) }
                                else -> emptyList()
                            }
                        }
                }
                if (altRecords != null) {
                    http3 {
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                        altSvcStore =
                            InMemoryAltSvcStore().also {
                                val end =
                                    io.ktor.util.date
                                        .getTimeMillis() + 3_600_000
                                it.put("https://server.test:$port", listOf(AltSvcEntry("h3", "alt.test", port, end, false)))
                            }
                    }
                }
                engine()
            }, block = { install(io.ktor.client.plugins.websocket.WebSockets) }).use { use(it, port) }
            return names.all()
        } finally {
            server.stopSuspend(0, 0)
        }
    }

    // ---- whose ClientHellos [names] tells

    /** A ClientHello without a name is told when this client sent it, and only then: another client's never gets that far. */
    @Test fun negative_onlyThisClientsNamelessHelloIsRecorded() =
        h3Test {
            val own = OwnSockets()
            val seen =
                names(emptyList(), Http3Discovery.H3Only, own = own) { c, port ->
                    testClient(Http3Discovery.H3Only).use { other ->
                        coroutineScope {
                            val strange = launch { runCatching { other.get("https://127.0.0.1:$port/") } }
                            withTimeout(10.seconds) { own.stranger.await() }
                            // the other client still tries meanwhile: a server that took it would have its hello by now
                            assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText())
                            strange.cancel()
                        }
                    }
                }
            assertEquals(listOf<String?>(null), seen)
        }

    // ---- a configured list and a record's `ech` that cannot be used

    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableRecordEchOverTcp() =
        clientTest {
            assertFalse(EchConfigList.parse(otherVersion).isUsable)
            assertFalse(EchConfigList.parse(otherKem).isUsable)
            for (ech in listOf(otherVersion, otherKem)) {
                val seen =
                    names(listOf(rec("server.test", "http/1.1", ech = ech)), engine = {
                        offers(listA)
                        // the first address answers nothing: the race goes on to the second, with the same offer
                        resolverForTest = { h, p -> listOf(TcpAddress(ByteArray(16).also { it[15] = 1 }, p)) + resolver(h, p) }
                    }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
                assertEquals(offered, seen)
            }
        }

    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableRecordEchOverQuic() =
        h3Test {
            for (mode in listOf(Http3Discovery.Auto, Http3Discovery.Preferred, Http3Discovery.H3Only)) {
                val seen =
                    names(listOf(rec("server.test", "h3", ech = otherVersion)), mode, engine = { offers(listA) }) { c, port ->
                        ok(c, port, HttpProtocolVersion.HTTP_3_0)
                    }
                assertEquals(offered, seen, "$mode")
            }
        }

    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableRecordEchByAWebSocket() =
        h3Test {
            for (alpn in listOf("http/1.1", "h3")) {
                val seen =
                    names(listOf(rec("server.test", alpn, ech = otherVersion)), engine = { offers(listA) }) { c, port ->
                        c.webSocket("wss://server.test:$port/ws") {
                            send(Frame.Text("x"))
                            assertEquals("x", (withTimeout(10.seconds) { incoming.receive() } as Frame.Text).readText())
                        }
                    }
                assertEquals(offered, seen, alpn)
            }
        }

    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableRecordEchByAWebTransportSession() =
        h3Test {
            val seen =
                names(listOf(rec("server.test", "h3", ech = otherVersion)), engine = { offers(listA) }) { c, port ->
                    c.webTransport("https://server.test:$port/wt").close(0, "")
                }
            assertEquals(offered, seen)
        }

    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableAlternativesEch() =
        h3Test {
            val seen =
                names(emptyList(), altRecords = listOf(rec("alt.test", "h3", ech = otherVersion)), engine = { offers(listA) }) { c, port ->
                    ok(c, port, HttpProtocolVersion.HTTP_3_0)
                }
            assertEquals(offered, seen)
        }

    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableRecordEchInsideAConnectTunnel() = offeredInsideAConnectTunnel(otherVersion)

    /** The configured list A goes to the server inside a CONNECT tunnel to a record's endpoint with [recordEch]. */
    private fun offeredInsideAConnectTunnel(recordEch: ByteArray) =
        clientTest {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(EchKey(EchTestKeys.B))), names)
            try {
                tlsProxy(port) { proxyPort, seen ->
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = resolver
                        connectTimeout = 20.seconds
                        proxies { this.resolver = ProxyResolver { ResolvedProxy.https("proxy.internal", proxyPort) } }
                        network {
                            httpsRecords =
                                HttpsRecordsForTest(private = true) { n -> listOf(rec("ep.test", "http/1.1", ech = recordEch)(n)) }
                        }
                        offers(listA)
                    }).use { c -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
                    assertTrue(seen.heads().all { it.first() == "CONNECT ep.test:$port HTTP/1.1" }, "${seen.heads()}")
                    assertEquals(offered, names.all())
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableRecordEchInsideAConnectUdpTunnel() =
        offeredInsideAConnectUdpTunnel(
            otherVersion,
        )

    /** The same inside a CONNECT-UDP tunnel. */
    private fun offeredInsideAConnectUdpTunnel(recordEch: ByteArray) =
        h3Test {
            val own = OwnSockets() // the server sees the tunnel's packets come from the proxy's socket
            val proxy =
                UdpProxy(
                    UdpProxyConfig(
                        targetFilter = UdpTargetFilter.addresses("127.0.0.1"),
                        resolver = { _ -> listOf(byteArrayOf(127, 0, 0, 1)) },
                        refuseOwnAddresses = false,
                        packetTooBig = false,
                        socketFactory = { own.open(InetSocketAddress("127.0.0.1", 0)) },
                    ),
                )
            val (proxyServer, proxyPort) =
                testServer(configure = { http3 { connectUdp = true } }) { routing { route("/") { connectUdp(proxy) } } }
            try {
                val seen =
                    names(listOf(rec("ep.test", "h3", ech = recordEch)), private = true, own = own, engine = {
                        offers(listA)
                        proxies { connectUdp = ConnectUdpProxy(UdpProxyTemplate.wellKnown("127.0.0.1:$proxyPort")) }
                    }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_3_0) }
                assertEquals(offered, seen)
            } finally {
                proxyServer.stop(100, 500)
            }
        }

    /** A resumption in 0-RTT: the early request's connection offers the configured list, and so does the one it is retried on. */
    @Test fun negative_aConfiguredListIsOfferedBesideAnUnusableRecordEchIn0Rtt() = offeredIn0Rtt(otherVersion)

    private fun offeredIn0Rtt(recordEch: ByteArray) =
        h3Test {
            val names = Names()
            val keys = EchServerKeys(listOf(EchKey(EchTestKeys.A)))
            val (server, port) = echServer(keys, names, earlyData = true)
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    resolverForTest = resolver
                    connectTimeout = 20.seconds
                    http3 { earlyData { enabled = true } }
                    network { httpsRecords = HttpsRecordsForTest { n -> listOf(rec("server.test", "h3", ech = recordEch)(n)) } }
                    offers(listA)
                }).use { c ->
                    val h3 = (c.engine as KuicksilverEngine).h3
                    ok(c, port, HttpProtocolVersion.HTTP_3_0)
                    withTimeout(30.seconds) { while (h3.ticketsForTest() == 0) yield() }
                    h3.dropConnectionsForTest().forEach { it.close() }
                    keys.rotate(listOf(EchKey(EchTestKeys.B)))
                    ok(c, port, HttpProtocolVersion.HTTP_3_0)
                }
                assertEquals(listOf<String?>("server.test") + offered, names.all())
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    // ---- a configured list and a record's `ech` that can be used: the configured one, on every path. The record's list is
    // the one the server's key opens, so a client that offered it would show the origin's name at once, without a retry

    @Test fun negative_aConfiguredListGoesBeforeARecordsOverTcp() =
        clientTest {
            val seen =
                names(listOf(rec("server.test", "http/1.1", ech = listB.bytes)), engine = { offers(listA) }) { c, port ->
                    ok(c, port, HttpProtocolVersion.HTTP_2_0)
                }
            assertEquals(offered, seen)
        }

    @Test fun negative_aConfiguredListGoesBeforeARecordsOverQuic() =
        h3Test {
            for (mode in listOf(Http3Discovery.Auto, Http3Discovery.Preferred, Http3Discovery.H3Only)) {
                val seen =
                    names(listOf(rec("server.test", "h3", ech = listB.bytes)), mode, engine = { offers(listA) }) { c, port ->
                        ok(c, port, HttpProtocolVersion.HTTP_3_0)
                    }
                assertEquals(offered, seen, "$mode")
            }
        }

    @Test fun negative_aConfiguredListGoesBeforeARecordsByAWebSocket() =
        h3Test {
            for (alpn in listOf("http/1.1", "h3")) {
                val seen =
                    names(listOf(rec("server.test", alpn, ech = listB.bytes)), engine = { offers(listA) }) { c, port ->
                        c.webSocket("wss://server.test:$port/ws") {
                            send(Frame.Text("x"))
                            assertEquals("x", (withTimeout(10.seconds) { incoming.receive() } as Frame.Text).readText())
                        }
                    }
                assertEquals(offered, seen, alpn)
            }
        }

    @Test fun negative_aConfiguredListGoesBeforeARecordsByAWebTransportSession() =
        h3Test {
            val seen =
                names(listOf(rec("server.test", "h3", ech = listB.bytes)), engine = { offers(listA) }) { c, port ->
                    c.webTransport("https://server.test:$port/wt").close(0, "")
                }
            assertEquals(offered, seen)
        }

    @Test fun negative_aConfiguredListGoesBeforeAnAlternativesRecord() =
        h3Test {
            val seen =
                names(emptyList(), altRecords = listOf(rec("alt.test", "h3", ech = listB.bytes)), engine = { offers(listA) }) { c, port ->
                    ok(c, port, HttpProtocolVersion.HTTP_3_0)
                }
            assertEquals(offered, seen)
        }

    @Test fun negative_aConfiguredListGoesBeforeARecordsInsideAConnectTunnel() = offeredInsideAConnectTunnel(listB.bytes)

    @Test fun negative_aConfiguredListGoesBeforeARecordsInsideAConnectUdpTunnel() = offeredInsideAConnectUdpTunnel(listB.bytes)

    @Test fun negative_aConfiguredListGoesBeforeARecordsIn0Rtt() = offeredIn0Rtt(listB.bytes)

    /**
     * Who forges the DNS answer: the record's `ech` is a key of the forger's, and the address is the forger's server, which
     * has no certificate for the origin or the public_name. It sees the configured list's public_name alone, whatever the
     * request does next, and the request fails (RFC 9849 section 6.1.6: a rejection that is not authenticated "MUST NOT" be
     * taken as "a secure signal to disable ECH", nor its retry configurations used).
     */
    @Test fun negative_aForgedRecordDoesNotLearnTheNameBesideAConfiguredList() =
        h3Test {
            for (alpn in listOf("http/1.1", "h3")) {
                for (keys in listOf(EchServerKeys(listOf(EchKey(EchTestKeys.B))), null)) {
                    val names = Names()
                    val (forger, port) =
                        echServer(keys, names, identity = {
                            TlsIdentity.fromDer(listOf(TestCerts.serverOtherCa), TestCerts.serverOtherCaKey.copyOf())
                        })
                    try {
                        testClient(Http3Discovery.Auto, engine = {
                            resolverForTest = resolver
                            connectTimeout = 20.seconds
                            network { httpsRecords = HttpsRecordsForTest { n -> listOf(rec("server.test", alpn, ech = listB.bytes)(n)) } }
                            offers(listA)
                        }).use { c -> assertFailsWith<Throwable> { c.get("https://server.test:$port/") } }
                        assertEquals(listOf<String?>(EchTestKeys.PUBLIC_NAME), names.all().distinct(), "$alpn, ECH keys: ${keys != null}")
                    } finally {
                        forger.stopSuspend(0, 0)
                    }
                }
            }
        }

    /**
     * RFC 9849 section 6.1.6: a server that authenticated for the configured list's public_name and sent no retry
     * configurations "securely disabled" ECH, and the client "SHOULD retry the handshake with a new transport connection and
     * ECH disabled". That is the next connection: the record's list, whose source is not authenticated, is not tried first.
     */
    @Test fun negative_aServerThatDisabledEchIsNotOfferedTheRecordsList() =
        h3Test {
            for (alpn in listOf("http/1.1", "h3")) {
                val seen =
                    names(listOf(rec("server.test", alpn, ech = listB.bytes)), keys = null, engine = { offers(listA) }) { c, port ->
                        ok(c, port, if (alpn == "h3") HttpProtocolVersion.HTTP_3_0 else HttpProtocolVersion.HTTP_2_0)
                    }
                assertEquals(offered, seen, alpn)
            }
        }

    /**
     * What one server answered stays with it: the first endpoint gives retry configurations (key B) and fails the retry; the
     * next record's endpoint, and the origin itself after an SVCB-optional set, are offered the configured list, not those.
     */
    @Test fun negative_oneEndpointsRetryConfigurationsAreNotOfferedToTheNext() =
        h3Test {
            for (alpn in listOf("http/1.1", "h3")) {
                for (origin in listOf(false, true)) {
                    val first = Names()
                    val (failing, otherPort) =
                        echServer(EchServerKeys(listOf(EchKey(EchTestKeys.B))), first, onHello = {
                            if (it ==
                                "server.test"
                            ) {
                                error("refused")
                            }
                        })
                    try {
                        val next =
                            if (origin) {
                                rec(
                                    "gone.test",
                                    alpn,
                                    ech = null,
                                    priority = 2,
                                )
                            } else {
                                rec("server.test", alpn, ech = listB.bytes, priority = 2)
                            }
                        val seen =
                            names(
                                listOf(rec("server.test", alpn, ech = listB.bytes, port = otherPort), next),
                                engine = { offers(listA) },
                            ) { c, port ->
                                ok(c, port, if (alpn == "h3" && !origin) HttpProtocolVersion.HTTP_3_0 else HttpProtocolVersion.HTTP_2_0)
                            }
                        assertEquals(offered, first.all().distinct(), "$alpn, origin: $origin: the first endpoint")
                        assertEquals(offered, seen, "$alpn, origin: $origin")
                    } finally {
                        failing.stopSuspend(0, 0)
                    }
                }
            }
        }

    /** `fromHttpsRecords = false` turns off the records' `ech` only: a host with an entry is offered the entry, at an endpoint and at the origin. */
    @Test fun negative_withoutTheRecordsEchTheConfiguredListIsOffered() =
        clientTest {
            for (target in listOf("server.test", "gone.test")) {
                val seen =
                    names(listOf(rec(target, "http/1.1", ech = listB.bytes)), engine = {
                        offers(listA)
                        tls { ech { fromHttpsRecords = false } }
                    }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
                assertEquals(offered, seen, target)
            }
        }

    /** `fromHttpsRecords = false`: a host without an entry is offered no list of its records, and may fall back to the origin. */
    @Test fun negative_withoutTheRecordsEchAHostWithoutAnEntryIsOfferedNone() =
        clientTest {
            for (target in listOf("server.test", "gone.test")) {
                val seen =
                    names(listOf(rec(target, "http/1.1", ech = listA.bytes)), engine = {
                        tls { ech { fromHttpsRecords = false } }
                    }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
                assertEquals(listOf<String?>("server.test"), seen, target)
            }
        }

    /**
     * RFC 9848 section 5.1 holds as without a configured list: when every endpoint has `ech` and none can be reached, the
     * request fails, though a connection to the origin would offer the configured list.
     */
    @Test fun negative_aConfiguredListDoesNotMakeAReliantRequestFallBack() =
        clientTest {
            val records = listOf(rec("gone.test", "http/1.1", ech = listB.bytes))
            assertEquals(emptyList(), reliantFailure(records, engine = { offers(listA) }))
        }

    // ---- one server that disabled ECH, and the next

    /**
     * RFC 9849 section 6.1.6: a rejection without retry configurations disables ECH for the server that sent it. The first
     * endpoint has no ECH keys and fails the retry too; the connection to the next one, another server, offers the
     * configured list again.
     */
    @Test fun negative_anEndpointThatDisabledEchDoesNotDisableItForTheNext() =
        h3Test {
            for (alpn in listOf("http/1.1", "h3")) {
                for (altSvc in listOf(false, true)) {
                    val first = Names()
                    // the first endpoint refuses the retry without ECH: its handshake fails
                    val (without, otherPort) = echServer(null, first, onHello = { if (it == "server.test") error("refused") })
                    try {
                        val next = rec("server.test", alpn, ech = null, priority = 2)
                        val seen =
                            if (altSvc) {
                                // the alternative's TCP side is the origin itself: that is the next server
                                val alternative = listOf(rec("server.test", "h3", ech = null, port = otherPort))
                                names(listOf(next), altRecords = alternative, engine = { offers(listA) }) { c, port ->
                                    ok(c, port, HttpProtocolVersion.HTTP_2_0)
                                }
                            } else {
                                val origin = listOf(rec("server.test", alpn, ech = null, port = otherPort), next)
                                names(origin, engine = { offers(listA) }) { c, port ->
                                    ok(c, port, if (alpn == "h3") HttpProtocolVersion.HTTP_3_0 else HttpProtocolVersion.HTTP_2_0)
                                }
                            }
                        assertEquals(offered, first.all().distinct(), "$alpn $altSvc: the first endpoint, then without ECH")
                        assertEquals(offered, seen, "$alpn $altSvc")
                    } finally {
                        without.stopSuspend(0, 0)
                    }
                }
            }
        }

    // ---- record sets of which only some `ech` can be used

    /** [names] of a request that must fail as SVCB-reliant: what the server saw. */
    private suspend fun reliantFailure(
        records: List<(String) -> SvcbRecord>,
        discovery: Http3Discovery = Http3Discovery.Auto,
        altRecords: List<(String) -> SvcbRecord>? = null,
        engine: KuicksilverEngineConfig.() -> Unit = {},
        use: suspend (HttpClient, Int) -> Unit = { c, port -> c.get("https://server.test:$port/") },
    ): List<String?> =
        names(records, discovery, altRecords, engine = engine) { c, port ->
            val e = assertFailsWith<Throwable> { use(c, port) }
            assertTrue("all of them have an ech parameter" in e.message.orEmpty(), "$e")
        }

    /** Every endpoint has `ech`, the one that can be used is down: the request fails, and the other is not contacted. */
    @Test fun negative_anUnusableEchBesideAUsableOneIsNotUsedInTheClear() =
        h3Test {
            for (alpn in listOf("http/1.1", "h3")) {
                val records = listOf(rec("gone.test", alpn, ech = listB.bytes), rec("server.test", alpn, ech = otherVersion, priority = 2))
                assertEquals(emptyList(), reliantFailure(records), alpn)
                assertEquals(emptyList(), reliantFailure(records.reversed()), alpn)
            }
        }

    @Test fun negative_aWebTransportSessionUsesNoUnusableEchBesideAUsableOne() =
        h3Test {
            val records = listOf(rec("gone.test", "h3", ech = listB.bytes), rec("server.test", "h3", ech = otherVersion, priority = 2))
            val seen = reliantFailure(records) { c, port -> c.webTransport("https://server.test:$port/wt") }
            assertEquals(emptyList(), seen)
        }

    /** RFC 9848 section 6: an alternative stands beside the origin's records, whose usable `ech` binds it too. */
    @Test fun negative_anAlternativeWithAnUnusableEchIsNotUsedForAReliantOrigin() =
        h3Test {
            val origin = listOf(rec("gone.test", "http/1.1", ech = listB.bytes))
            assertEquals(emptyList(), reliantFailure(origin, altRecords = listOf(rec("alt.test", "h3", ech = otherVersion))))
            // the alternative's own set: its usable endpoint is down
            val seen =
                names(
                    emptyList(),
                    altRecords =
                        listOf(rec("gone.test", "h3", ech = listB.bytes), rec("alt.test", "h3", ech = otherVersion, priority = 2)),
                ) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
            assertEquals(listOf<String?>("server.test"), seen, "the SVCB-optional origin over TCP")
        }

    /**
     * The set's usable `ech` counts also when its endpoint is for a protocol the call does not use: HTTP/3 alone here, TCP
     * alone in the last case. The endpoint left for the call has an unusable one and is not used.
     */
    @Test fun negative_anUnusableEchBesideAUsableOneOfAnotherProtocolIsNotUsedInTheClear() =
        h3Test {
            val records =
                listOf(rec("server.test", "http/1.1", ech = listB.bytes), rec("server.test", "h3", ech = otherVersion, priority = 2))
            assertEquals(emptyList(), reliantFailure(records, Http3Discovery.H3Only), "H3Only")
            val session = reliantFailure(records) { c, port -> c.webTransport("https://server.test:$port/wt") }
            assertEquals(emptyList(), session, "WebTransport")
            // the alternative's own set: HTTP/3 only, whatever the call may use
            val alternative = listOf(rec("alt.test", "h2", ech = listB.bytes), rec("alt.test", "h3", ech = otherVersion, priority = 2))
            val seen = names(emptyList(), altRecords = alternative) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
            assertEquals(listOf<String?>("server.test"), seen, "the SVCB-optional origin over TCP")
            val tcp = listOf(rec("server.test", "h3", ech = listB.bytes), rec("server.test", "http/1.1", ech = otherVersion, priority = 2))
            assertEquals(emptyList(), reliantFailure(tcp, engine = { http3 { enabled = false } }), "HTTP/3 off")
        }

    /** RFC 9460 section 8: records of which none is compatible with the call are as none, whatever `ech` they have. */
    @Test fun aSetWithoutACompatibleEndpointIsNotSvcbReliant() =
        clientTest {
            val records = listOf(rec("server.test", "h3", ech = listB.bytes))
            val seen = names(records, engine = { http3 { enabled = false } }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
            assertEquals(listOf<String?>("server.test"), seen)
        }

    /** The endpoint left out changes nothing for one without `ech`, which keeps the set SVCB-optional (RFC 9848 section 8). */
    @Test fun anEndpointWithoutEchIsStillUsedBesideAnUnusableOne() =
        clientTest {
            val asked = Names()
            val records =
                listOf(
                    rec("gone.test", "http/1.1", ech = listB.bytes),
                    rec("unusable.test", "http/1.1", ech = otherKem, priority = 2),
                    rec("plain.test", "http/1.1", ech = null, priority = 3),
                )
            names(records, engine = {
                resolverForTest = { h, p ->
                    asked.add(h)
                    resolver(h, p)
                }
            }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
            assertTrue("plain.test" in asked.all(), "${asked.all()}")
            assertFalse("unusable.test" in asked.all(), "${asked.all()}")
        }

    /** A set without any usable `ech` is used with GREASE (RFC 9849 section 6.1, SHOULD), and is SVCB-reliant all the same. */
    @Test fun aSetWithoutAnyUsableEchIsUsed() =
        clientTest {
            val seen =
                names(listOf(rec("server.test", "http/1.1", ech = otherVersion))) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
            assertEquals(listOf<String?>("server.test"), seen)
            assertEquals(emptyList(), reliantFailure(listOf(rec("gone.test", "http/1.1", ech = otherVersion))))
        }

    /** With a configured list the endpoint whose own `ech` cannot be used hides the name like any other: it stays. */
    @Test fun anUnusableEchBesideAUsableOneIsUsedWithTheConfiguredList() =
        clientTest {
            val records =
                listOf(rec("gone.test", "http/1.1", ech = listB.bytes), rec("server.test", "http/1.1", ech = otherVersion, priority = 2))
            assertEquals(offered, names(records, engine = { offers(listA) }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) })
        }

    // ---- two resolutions, of which one is not answered

    /**
     * The origin's records are in when the connect timeout ends the wait for the alternative's: they are used, with their
     * `ech` (RFC 9848 section 5.1), also over a secure source, where only the alternative counts as failed (RFC 9460
     * section 3.1).
     */
    @Test fun negative_theOriginsRecordsAreKeptWhenTheAlternativesAreNotAnswered() =
        h3Test {
            for (secure in listOf(false, true)) {
                val seen =
                    names(
                        listOf(rec("server.test", "http/1.1", ech = listA.bytes)),
                        altRecords = emptyList(),
                        secure = secure,
                        stalled = setOf("alt.test"),
                        engine = { connectTimeout = 5.seconds },
                    ) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
                assertEquals(offered, seen, "secure=$secure")
            }
        }

    /** The other way round: the alternative's records are kept when the origin's are not answered. */
    @Test fun negative_theAlternativesRecordsAreKeptWhenTheOriginsAreNotAnswered() =
        h3Test {
            val seen =
                names(
                    emptyList(),
                    altRecords = listOf(rec("alt.test", "h3", ech = listA.bytes)),
                    stalled = setOf("server.test"),
                    engine = { connectTimeout = 5.seconds },
                ) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_3_0) }
            assertEquals(offered, seen)
        }

    // ---- the keys of configLists

    private fun taken(engine: KuicksilverEngineConfig.() -> Unit) = runCatching { testClient(engine = engine).close() }

    private val impossible =
        listOf(
            "server.test:443",
            " server.test",
            "server.test ",
            "*.server.test",
            "https://server.test",
            "server.test/",
            "b\u00fccher.test",
            "",
            ".",
            "a..test",
            ".server.test",
            "server.test..",
            "se%72ver.test",
            "[server.test]:443",
            "[::1]:443",
            "127.1",
            "010.0.0.1",
            "under_score.test",
            "user@server.test",
            "-a.test",
        )

    @Test fun negative_aKeyNoRequestsHostEqualsIsRefused() {
        for (key in impossible) {
            val e = taken { tls { ech { configLists = mapOf(key to listA) } } }.exceptionOrNull()
            assertTrue(e is IllegalArgumentException, "$key: $e")
            assertTrue("tls { ech { configLists } }[\"$key\"]" in e.message.orEmpty(), "$key: ${e.message}")
            assertFalse("proxies" in e.message.orEmpty(), "$key: ${e.message}")
        }
    }

    @Test fun negative_aProxysKeyNoProxysHostEqualsIsRefused() {
        for (key in impossible) {
            val e = taken { proxies { tls { ech { configLists = mapOf(key to listA) } } } }.exceptionOrNull()
            assertTrue(e is IllegalArgumentException, "$key: $e")
            assertTrue("proxies { tls { ech { configLists } } }[\"$key\"]" in e.message.orEmpty(), "$key: ${e.message}")
        }
        val twice = taken { proxies { tls { ech { configLists = mapOf("proxy.test" to listA, "PROXY.test." to listB) } } } }
        assertTrue("name one host (proxy.test)" in twice.exceptionOrNull()?.message.orEmpty(), "$twice")
        val unusable =
            taken { proxies { tls { ech { configLists = mapOf("proxy.test" to EchConfigList.parse(otherVersion)) } } } }.exceptionOrNull()
        assertTrue(unusable is IllegalArgumentException && "proxy.test" in unusable.message.orEmpty(), "$unusable")
    }

    /**
     * An IP address is no key, however it is written: the ClientHello that ECH hides carries no address (RFC 6066 section 3:
     * "Literal IPv4 and IPv6 addresses are not permitted in "HostName""), so no connection to it could offer the list.
     */
    @Test fun negative_anIpAddressIsNoKey() {
        for (key in listOf(
            "127.0.0.1",
            "127.0.0.1.",
            "::1",
            "[::1]",
            "[2001:DB8::1]",
            "0:0:0:0:0:0:0:1",
            "[fe80::1%25en0]",
            "fe80::1%en0",
            "::ffff:192.0.2.1",
        )) {
            val e = taken { tls { ech { configLists = mapOf(key to listA) } } }.exceptionOrNull()
            assertTrue(e is IllegalArgumentException && "it is an IP address" in e.message.orEmpty(), "$key: $e")
            assertTrue("tls { ech { configLists } }[\"$key\"]" in e.message.orEmpty(), "$key: ${e.message}")
            val p = taken { proxies { tls { ech { configLists = mapOf(key to listA) } } } }.exceptionOrNull()
            assertTrue(p is IllegalArgumentException && "it is an IP address" in p.message.orEmpty(), "proxies, $key: $p")
        }
    }

    /** A request to an address goes on as before beside another host's entry: no configuration, over TCP and HTTP/3. */
    @Test fun aRequestToAnAddressIsServedBesideAnEntry() =
        h3Test {
            for (mode in listOf(null, Http3Discovery.H3Only)) {
                val names = Names()
                val (server, port) = echServer(EchServerKeys(listOf(EchKey(EchTestKeys.A))), names)
                try {
                    testClient(mode, engine = { offers(listA) }).use { c ->
                        assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText(), "$mode")
                    }
                    assertEquals(listOf<String?>(null), names.all(), "$mode")
                } finally {
                    server.stopSuspend(0, 0)
                }
            }
        }

    /** What compares equal to a host name the engine takes stays a key, however it is written. */
    @Test fun keysThatEqualARequestsHostAreTaken() {
        for (key in listOf(
            "server.test",
            "SERVER.Test",
            "server.test.",
            "[server.test]",
            "xn--bcher-kva.test",
            "XN--BCHER-KVA.test",
            "localhost",
            "1.a",
        )) {
            taken { tls { ech { configLists = mapOf(key to listA) } } }.getOrThrow()
            taken { proxies { tls { ech { configLists = mapOf(key to listA) } } } }.getOrThrow()
        }
    }

    // ---- a build without ECH

    /**
     * RFC 9848 section 5.1 binds "ECH-capable" clients: in a build without ECH the records' `ech` is as good as absent, so a
     * request whose endpoints all have one still falls back to the origin.
     */
    @Test fun negative_aBuildWithoutEchIsNotSvcbReliant() =
        clientTest {
            val records = listOf(rec("gone.test", "http/1.1", ech = listB.bytes))
            val seen =
                names(records, engine = { echInBuildForTest = false }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
            assertEquals(listOf<String?>("server.test"), seen)
            assertEquals(emptyList(), reliantFailure(records), "the control: this build has ECH")
        }

    /**
     * RFC 9848 section 5.3 (no ClientHello before the resolution completed) is for clients that support ECH: without it the
     * records are waited for `httpsRecordWait` at most. The lookup never answers, and both the engine's bound for a
     * lookup (30 s) and the connect timeout are longer than the test may take.
     */
    @Test fun negative_aBuildWithoutEchDoesNotWaitForTheRecords() =
        clientTest(20.seconds) {
            val seen =
                names(emptyList(), stalled = setOf("server.test"), engine = {
                    echInBuildForTest = false
                    connectTimeout = 600.seconds
                }) { c, port -> ok(c, port, HttpProtocolVersion.HTTP_2_0) }
            assertEquals(listOf<String?>("server.test"), seen)
        }
}
