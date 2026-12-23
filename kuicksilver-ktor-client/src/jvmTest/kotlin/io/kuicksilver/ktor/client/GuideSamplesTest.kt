// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.engine.http
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.api.createClientPlugin
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.discard
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.http2Settings
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.ktor.network.websocket.PerMessageDeflate
import io.kuicksilver.ktor.server.peerCertificates
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.qlog.AsyncQlogSink
import io.kuicksilver.quic.qlog.DirectoryQlogSink
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.EchConfigList
import io.kuicksilver.tls.SpkiSha256
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.io.readString
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import io.ktor.server.websocket.WebSockets as ServerWebSockets
import io.ktor.server.websocket.webSocket as serverWebSocket
import io.kuicksilver.ktor.server.Kuicksilver as KuicksilverServer
import io.kuicksilver.ktor.server.webTransport as webTransportRoute

/** The client code blocks of the Ktor engine pages of docs/guide, kept compiling and running (block markers `guide:ktor:client*`). */
class GuideSamplesTest {
    @Test fun guideHasEveryMarker() {
        val guide =
            generateSequence(File("").absoluteFile) {
                it.parentFile
            }.map { File(it, "docs/guide") }
                .first { it.isDirectory }
                .listFiles { f -> f.name.endsWith(".md") }!!
                .joinToString("\n") { it.readText() }
        assertTrue("guide:ktor:client" in guide, "marker client")
        assertTrue("guide:ktor:pool" in guide, "marker pool")
        assertTrue("guide:ktor:webtransport-client" in guide, "marker webtransport-client")
        assertTrue("guide:ktor:priority-client" in guide, "marker priority-client")
        assertTrue("guide:ktor:proxy" in guide, "marker proxy")
        assertTrue("guide:ktor:connect-udp-client" in guide, "marker connect-udp-client")
        assertTrue("guide:ktor:websocket-deflate-client" in guide, "marker websocket-deflate-client")
        assertTrue("guide:ktor:client-diagnostics" in guide, "marker client-diagnostics")
        assertTrue("guide:ktor:http3-switch" in guide, "marker http3-switch")
        assertTrue("guide:ktor:http2-client" in guide, "marker http2-client")
        assertTrue("guide:ktor:h2c-client" in guide, "marker h2c-client")
        assertTrue("guide:ktor:coalescing" in guide, "marker coalescing")
        assertTrue("guide:ktor:mtls-client" in guide, "marker mtls-client")
        assertTrue("guide:ktor:protocol-log" in guide, "marker protocol-log")
        assertTrue("guide:ktor:client-connection" in guide, "marker client-connection")
        assertTrue("guide:ktor:client-failure" in guide, "marker client-failure")
    }

    @Test fun connectionSample() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            val url = "https://127.0.0.1:$port/"
            try {
                HttpClient(Kuicksilver) { engine { tls { trust = ClientFixtures.trust } } }.use { client ->
                    // guide:ktor:client-connection
                    val d =
                        client.prepareGet(url).execute { response ->
                            response.bodyAsChannel().discard()
                            response.kuicksilverDiagnostics
                        }
                    val c = d?.connection
                    if (c is QuicConnectionSnapshot) {
                        println(
                            "HTTP/3 ${c.connectionId}: path #${c.path?.id?.value} ${c.localAddress}, srtt ${c.smoothedRtt}, ${c.pathChanges} moves",
                        )
                    } else if (c is TcpConnectionSnapshot) {
                        println("${c.protocol} to ${c.remoteAddress} (${c.alpn}), reused=${c.reused}")
                    }

                    assertIs<TcpConnectionSnapshot>(d?.connection) // Auto: the first call goes over TCP
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun failureSample() =
        clientTest {
            // nothing listens there: the TCP connect is refused
            val port =
                io.ktor.network.selector.SelectorManager().use { sm ->
                    io.kuicksilver.ktor.network
                        .bindTcp(
                            sm,
                            "127.0.0.1",
                            0,
                        ).use { (it.localAddress as io.ktor.network.sockets.InetSocketAddress).port }
                }
            val url = "https://127.0.0.1:$port/"
            HttpClient(Kuicksilver) { engine { tls { trust = ClientFixtures.trust } } }.use { client ->
                var seen: ProtocolDiagnostics? = null
                // guide:ktor:client-failure
                try {
                    client.get(url)
                } catch (e: Exception) {
                    val d = e.kuicksilverDiagnostics
                    val over =
                        when (d?.transport) {
                            Transport.Quic -> "QUIC"
                            Transport.Tcp -> "TCP"
                            null -> "no transport"
                        }
                    println("failed over $over: $e; HTTP/3 before it: ${d?.h3Failure}")
                    d?.connectFailures?.forEach { f: ConnectFailure -> println("  ${f.stage} to ${f.address}: ${f.cause}") }
                    seen = d
                }

                assertEquals(Transport.Tcp, seen?.transport)
                assertEquals(ConnectStage.TcpConnect, seen?.connectFailures?.single()?.stage)
            }
        }

    @Test fun diagnosticsSample() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            val url = "https://127.0.0.1:$port/"
            try {
                HttpClient(Kuicksilver) { engine { tls { trust = ClientFixtures.trust } } }.use { client ->
                    // guide:ktor:client-diagnostics
                    val response = client.get(url)
                    val d = response.kuicksilverDiagnostics
                    if (d == null) {
                        println("not served by Kuicksilver: create the client with HttpClient(Kuicksilver)")
                    } else if (d.protocol != HttpProtocolVersion.HTTP_3_0) {
                        println("HTTP/3 not used: ${d.fallback} (alternative ${d.alternative} via ${d.alternativeSource})")
                    }

                    assertEquals(FallbackReason.NoAlternative, d?.fallback)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun http3SwitchSample() =
        clientTest {
            val remoteConfig = MutableStateFlow(true)
            // guide:ktor:http3-switch
            val quicAllowed: StateFlow<Boolean> = remoteConfig
            val client =
                HttpClient(Kuicksilver) {
                    engine { http3 { allowed = { quicAllowed.value } } }
                }
            client.closeHttp3Connections()

            client.use { c ->
                remoteConfig.value = false
                val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
                try {
                    // the guide's client with the test trust: switched off, a Preferred request goes over HTTP/1.1
                    HttpClient(Kuicksilver) {
                        engine {
                            tls { trust = ClientFixtures.trust }
                            http3 {
                                discovery = Http3Discovery.Preferred
                                allowed = { quicAllowed.value }
                            }
                        }
                    }.use { t -> assertEquals(HttpProtocolVersion.HTTP_1_1, t.get("https://127.0.0.1:$port/").version) }
                } finally {
                    server.stopSuspend(100, 1000)
                }
                assertTrue(c.engine is KuicksilverEngine)
            }
        }

    @Test fun webSocketDeflateSample() =
        clientTest {
            // guide:ktor:websocket-deflate-client
            val client =
                HttpClient(Kuicksilver) {
                    install(WebSockets) {
                        channels { incoming = bounded(8) } // messages the session has not read yet; Ktor's default is unlimited
                        extensions { install(PerMessageDeflate) }
                    }
                }

            val (server, port) =
                testServer(plain = true) {
                    install(ServerWebSockets) { extensions { install(PerMessageDeflate) } }
                    routing { serverWebSocket("/ws") { send(Frame.Text(call.request.headers["Sec-WebSocket-Extensions"] ?: "none")) } }
                }
            try {
                client.use { c ->
                    c.webSocket("ws://127.0.0.1:$port/ws") {
                        assertEquals("permessage-deflate", (incoming.receive() as Frame.Text).readText())
                    }
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun observabilityAndZeroRttSamples() {
        // guide:ktor:client-observability
        val observed =
            HttpClient(Kuicksilver) {
                engine {
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun protocolSelected(
                                    request: HttpRequestData,
                                    protocol: HttpProtocolVersion,
                                    reason: ProtocolReason,
                                ) {
                                    println("${request.url}: $protocol ($reason)")
                                }
                            }
                        qlog = AsyncQlogSink(DirectoryQlogSink("qlog"))
                    }
                }
            }
        observed.close()
    }

    @Test fun altSvcStoreFileSample() {
        val filesDir =
            java.nio.file.Files
                .createTempDirectory("guide-altsvc")
                .toFile() // Context.filesDir on Android
        try {
            // guide:ktor:altsvc-store-android
            val client =
                HttpClient(Kuicksilver) {
                    engine {
                        http3 { altSvcStore = FileAltSvcStore(File(filesDir, "altsvc.tsv")) }
                    }
                }
            client.close()
        } finally {
            filesDir.deleteRecursively()
        }
    }

    @Test fun webTransportClientSample() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing {
                        webTransportRoute("/echo", protocols = listOf("echo-v1")) { s ->
                            val st = s.acceptBidi()
                            st.input.copyTo(st.output)
                            st.output.flushAndClose()
                            s.closed.await()
                        }
                    }
                }
            try {
                testClient(Http3Discovery.Auto).use { client ->
                    val url = "https://127.0.0.1:$port/echo"
                    // guide:ktor:webtransport-client
                    val session = client.webTransport(url, protocols = listOf("echo-v1"))
                    val stream = session.openBidi()
                    stream.output.writeFully("ping".encodeToByteArray())
                    stream.output.flushAndClose()
                    println(stream.input.readBuffer().readString())
                    session.close(0, "done")
                    assertEquals("echo-v1", session.protocol)
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun priorityClientSample() =
        h3Test {
            val (server, port) =
                testServer {
                    routing {
                        get("/index.html") { call.respondText("${call.request.headers["priority"]}") }
                        get("/video.mp4") { call.respondText("video") }
                    }
                }
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    val origin = "https://127.0.0.1:$port"
                    // guide:ktor:priority-client
                    val page = client.get("$origin/index.html") { priority(urgency = 1) }
                    client.prepareGet("$origin/video.mp4") { priority(urgency = 5, incremental = true) }.execute { response ->
                        response.updatePriority(urgency = 2, incremental = true) // now in view: more urgent
                        response.bodyAsChannel().discard()
                    }
                    assertEquals("u=1", page.bodyAsText())
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun connectUdpProxySample() {
        val password = "secret"
        // guide:ktor:connect-udp-client
        val client =
            HttpClient(Kuicksilver) {
                engine {
                    proxies {
                        connectUdp =
                            ConnectUdpProxy(
                                UdpProxyTemplate.parse("https://masque.example/.well-known/masque/udp/{target_host}/{target_port}/"),
                                ProxyCredentials("user", password),
                            ) { url -> !url.host.endsWith(".internal.test") }
                    } // these go the usual way
                }
            }
        client.use {
            val p = (it.engine as KuicksilverEngine).config.proxies.connectUdp!!
            assertEquals(false, p.applies(io.ktor.http.Url("https://a.internal.test/"))) // ClientConnectUdpProxyTest runs one
            assertEquals("masque.example", p.template.authority)
        }
    }

    @Test fun proxySample() =
        clientTest {
            // guide:ktor:proxy
            val password = System.getenv("PROXY_PASSWORD") ?: ""
            // one proxy for everything, with credentials for it
            val viaProxy =
                HttpClient(Kuicksilver) {
                    engine {
                        proxy = ProxyBuilder.http("http://proxy.corp.test:3128")
                        proxies { credentials = ProxyCredentials("user", password) } // for `proxy` only
                    }
                }
            // a resolver of your own: its proxy carries its own credentials (ProxyResolvers.Environment takes them from https_proxy)
            val perHost =
                HttpClient(Kuicksilver) {
                    engine {
                        proxies {
                            resolver =
                                ProxyResolver { url ->
                                    if (url.host.endsWith(".internal.test")) {
                                        null // direct
                                    } else {
                                        ResolvedProxy.http("proxy.corp.test", 3128, ProxyCredentials("user", password))
                                    }
                                }
                        }
                    }
                }
            // an https:// proxy: TLS to the proxy itself, the CONNECT and the credentials inside it
            val overTls =
                HttpClient(Kuicksilver) {
                    engine {
                        proxies {
                            resolver =
                                ProxyResolver { ResolvedProxy.https("proxy.corp.test", 443, ProxyCredentials("user", password)) }
                            tls { trust = TrustConfig.Platform } // the proxy's own trust (default: the origin's, without pins)
                        }
                    }
                }
            overTls.use {
                val resolver = (it.engine as KuicksilverEngine).config.proxies.resolver
                assertEquals("https://proxy.corp.test:443", resolver.proxyFor(io.ktor.http.Url("https://example.test/")).toString())
            }
            viaProxy.close()
            perHost.use {
                val resolver = (it.engine as KuicksilverEngine).config.proxies.resolver
                assertEquals(null, resolver.proxyFor(io.ktor.http.Url("https://a.internal.test/")))
                assertEquals("user", resolver.proxyFor(io.ktor.http.Url("https://example.test/"))?.credentials?.user)
            }
        }

    @Test fun dnsSample() =
        clientTest {
            // guide:ktor:dns
            // fixed addresses for some names, the system's resolver for the rest
            val fixed = mapOf("api.example.test" to listOf(IpAddress.parse("192.0.2.10"), IpAddress.parse("2001:db8::10")))
            val client =
                HttpClient(Kuicksilver) {
                    engine {
                        network { dns = Dns { name -> fixed[name] ?: Dns.System.lookup(name) } }
                    }
                }
            // a blocking resolver (here the JDK's; an OkHttp Dns alike) runs on threads of its own
            val blocking =
                HttpClient(Kuicksilver) {
                    engine {
                        network {
                            dns =
                                Dns.blocking { name ->
                                    java.net.InetAddress
                                        .getAllByName(name)
                                        .map { IpAddress.of(it) }
                                }
                        }
                    }
                }
            blocking.close()
            client.use {
                val dns = (it.engine as KuicksilverEngine).config.network.dns
                assertEquals(fixed["api.example.test"], dns.lookup("api.example.test"))
                assertEquals(listOf(IpAddress.parse("127.0.0.1")), dns.lookup("127.0.0.1"))
            }
        }

    @Test
    fun poolSample() {
        // guide:ktor:pool
        val client =
            HttpClient(Kuicksilver) {
                engine {
                    pool {
                        maxConnections = 1000 // TCP connections (HTTP/1.1, HTTP/2) of the engine, idle ones included
                        maxConnectionsPerRoute = 100 // ... to one route (scheme, host, port, proxy)
                        maxIdleConnectionsPerRoute = 4 // idle keep-alive connections kept per route
                        idleTimeout = 5.minutes // idle HTTP/1.1, HTTP/2 and HTTP/3 connections are closed after this
                        maxConnectionLifetime = null // age after which a connection takes no new requests; null: none
                    }
                }
            }
        client.use {
            val config = it.engine.config as KuicksilverEngineConfig
            assertEquals(1000, config.pool.maxConnections)
            assertEquals(5.minutes, config.pool.idleTimeout)
        }
    }

    @Test
    fun coalescingSample() {
        // guide:ktor:coalescing
        val client =
            HttpClient(Kuicksilver) {
                engine {
                    // another origin's HTTP/2 or HTTP/3 connection may carry a request when its certificate passes every check
                    // for the request's host and that host resolves to its address (off by default)
                    pool { coalescing = true }
                }
            }
        client.use {
            val config = it.engine.config as KuicksilverEngineConfig
            assertTrue(config.pool.coalescing)
        }
    }

    @Test
    fun http2Sample() {
        // guide:ktor:http2-client
        val client =
            HttpClient(Kuicksilver) {
                engine {
                    http2 {
                        pingInterval = 30.seconds // a keep-alive PING; null (the default): none
                        settings { initialStreamWindow = 1 shl 20 } // our windows and limits (threat model 3.23)
                    }
                }
            }
        client.use {
            val config = it.engine.config as KuicksilverEngineConfig
            assertTrue(config.http2.enabled)
            assertEquals(30.seconds, config.http2.pingInterval)
            assertEquals(1 shl 20, config.resolveHttp2Settings().initialStreamWindow)
        }
    }

    @Test
    fun h2cClientSample() {
        // guide:ktor:h2c-client
        val client =
            HttpClient(Kuicksilver) {
                engine {
                    http2 {
                        // these http:// origins speak HTTP/2 over cleartext TCP (h2c, prior knowledge); every other stays HTTP/1.1
                        priorKnowledge = setOf(HostPort("backend.internal", 8080))
                    }
                }
            }
        client.use {
            val config = it.engine.config as KuicksilverEngineConfig
            assertEquals(setOf(HostPort("backend.internal", 8080)), config.http2.priorKnowledge) // ClientH2cTest serves it
        }
    }

    @Test fun mtlsClientSample() =
        h3Test {
            val clientChainPem = TestCerts.toPem("CERTIFICATE", TestCerts.client)
            val clientKeyPem = TestCerts.toPem("PRIVATE KEY", TestCerts.clientKey)
            val serverCaPem = TestCerts.toPem("CERTIFICATE", TestCerts.testCa)
            val server =
                embeddedServer(KuicksilverServer, configure = {
                    tlsConnector {
                        tls { identity = ClientFixtures.identity() }
                        host = "127.0.0.1"
                        port = 0
                        tls {
                            clientAuth = ClientAuth.Required
                            clientTrust = ClientFixtures.trust
                        }
                    }
                }) {
                    routing {
                        get(
                            "/",
                        ) { call.respondText("${call.request.httpVersion} ${call.request.peerCertificates.first().dnsNames}") }
                    }
                }
            server.startSuspend(false)
            val port =
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port
            try {
                // guide:ktor:mtls-client
                val identity = TlsIdentity.fromPem(clientChainPem, clientKeyPem.toCharArray()) // every target; the key array is zeroed
                val client =
                    HttpClient(Kuicksilver) {
                        engine {
                            tls {
                                this.identity = identity // presented over HTTP/3, HTTP/2 and HTTP/1.1 alike
                                // or keep Platform for a public server certificate
                                trust = TrustConfig.AnchoredCa(Certificate.parsePem(serverCaPem))
                            }
                        }
                    }

                client.use { c -> assertEquals("HTTP/2 [client.test]", c.get("https://127.0.0.1:$port/").bodyAsText()) }
                HttpClient(Kuicksilver) {
                    engine {
                        tls {
                            this.identity = identity
                            trust = ClientFixtures.trust
                        }
                        http3 { discovery = Http3Discovery.H3Only }
                    }
                }.use { c -> assertEquals("HTTP/3 [client.test]", c.get("https://127.0.0.1:$port/").bodyAsText()) }
                // without a certificate: the server ends the QUIC handshake with certificate_required (0x0100 + 116)
                val without =
                    assertFails {
                        HttpClient(Kuicksilver) {
                            engine {
                                tls { trust = ClientFixtures.trust }
                                http3 { discovery = Http3Discovery.H3Only }
                            }
                        }.use { c -> c.get("https://127.0.0.1:$port/") }
                    }
                assertIs<QuicException.ConnectionLost.TransportClosed>(without, without.toString())
                assertEquals(0x0174L, without.code)
                assertIs<TlsException.AlertReceived>(without.cause, without.toString())
                // over TCP (HTTP/3 off), and in Preferred mode, where HTTP/3 fails first and the call goes on over TCP: there the
                // TLS handshake completes on the client's side and the alert ends the HTTP/2 connection (the server offers h2 by
                // default), so the TCP failure is thrown alone
                val h3Failures = mutableListOf<Throwable?>()
                for (mode in listOf(null, Http3Discovery.Preferred)) {
                    val e =
                        assertFails {
                            HttpClient(Kuicksilver) {
                                engine {
                                    tls { trust = ClientFixtures.trust }
                                    http3 { mode?.let { discovery = it } ?: run { enabled = false } }
                                    observability {
                                        eventListener =
                                            object : KuicksilverEventListener() {
                                                override fun raceEnded(
                                                    request: HttpRequestData,
                                                    winner: HttpProtocolVersion,
                                                    headStart: kotlin.time.Duration,
                                                    h3Failure: Throwable?,
                                                ) {
                                                    h3Failures += h3Failure
                                                }

                                                override fun fallback(
                                                    request: HttpRequestData,
                                                    cause: Throwable,
                                                ) {
                                                    h3Failures += cause
                                                }
                                            }
                                    }
                                }
                            }.use { c -> c.get("https://127.0.0.1:$port/") }
                        }
                    assertIs<io.kuicksilver.http2.runtime.Http2Exception.ConnectionClosed>(e, "$mode: $e")
                    assertEquals("the connection was lost: TLS alert received from the peer: certificate_required (116)", e.message)
                    assertIs<TlsException.AlertReceived>(generateSequence<Throwable>(e) { it.cause }.last(), "$mode: $e")
                    // nothing but the diagnostics of the failed call rides along
                    assertEquals(emptyList(), e.suppressed.filter { it !is FailureDiagnostics }, "$mode: $e")
                    if (mode == null) {
                        assertEquals(emptyList(), h3Failures, "H1Only never tries HTTP/3")
                    } else {
                        // HTTP/3 was tried alongside TCP: the race ended, and if HTTP/3 had failed by then it was with the alert
                        // (CRYPTO_ERROR 0x0100 + 116); when TCP's alert ends the call first, HTTP/3 is still pending (null)
                        assertTrue(h3Failures.isNotEmpty(), "Preferred raced HTTP/3")
                        assertTrue(
                            h3Failures.all { it == null || (it is QuicException.ConnectionLost.TransportClosed && it.code == 0x0174L) },
                            "$h3Failures",
                        )
                    }
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun protocolLogSample() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            val lines = mutableListOf<String>()

            fun logLine(line: String) {
                lines += line
            }
            try {
                // guide:ktor:protocol-log
                val client =
                    HttpClient(Kuicksilver) {
                        engine {
                            tls { trust = ClientFixtures.trust }
                            // the engine's own line per call that HTTP/3 could have served, into your logging
                            observability {
                                logger =
                                    object : KuicksilverLogger {
                                        override fun isEnabled(level: LogLevel) = level >= LogLevel.Info

                                        override fun log(
                                            level: LogLevel,
                                            message: String,
                                            cause: Throwable?,
                                        ) = logLine("$level $message")
                                    }
                            }
                            // the HTTP/3 failure itself, when it happens; why the call did not use HTTP/3 is on the response
                            observability {
                                eventListener =
                                    object : KuicksilverEventListener() {
                                        override fun fallback(
                                            request: HttpRequestData,
                                            cause: Throwable,
                                        ) = logLine("HTTP/3 failed for ${request.url.host}: $cause")
                                    }
                            }
                        }
                        // one line per response: the protocol and why
                        install(
                            createClientPlugin("ProtocolLog") {
                                onResponse { response ->
                                    val d = response.kuicksilverDiagnostics ?: return@onResponse
                                    logLine(
                                        "${response.call.request.url} -> ${d.protocol} (${d.reason}, fallback=${d.fallback}, h3Failure=${d.h3Failure})",
                                    )
                                }
                            },
                        )
                    }

                client.use { it.get("https://127.0.0.1:$port/") }
                // the server advertises HTTP/3 in this response: the engine's "no usable HTTP/3 alternative" line does not come
                assertEquals(listOf("https://127.0.0.1:$port/ -> HTTP/1.1 (NoAlternative, fallback=NoAlternative, h3Failure=null)"), lines)
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    // The guide's minimal client uses the platform trust store; the test server's certificate comes from a test CA, so the
    // sample's `HttpClient(Kuicksilver)` resolves to this member, which adds that CA and nothing else.
    @Suppress("FunctionName")
    private fun HttpClient(engine: HttpClientEngineFactory<KuicksilverEngineConfig>): HttpClient =
        io.ktor.client.HttpClient(engine) { engine { tls { trust = ClientFixtures.trust } } }

    @Test fun minimalClientSample() =
        clientTest {
            val served = MutableStateFlow(0)
            val (server, port) =
                testServer {
                    routing {
                        get("/") {
                            served.value++
                            call.respondText("hello")
                        }
                    }
                }
            val url = "https://127.0.0.1:$port/"
            try {
                // the first screen of the guide (guide:ktor:first-screen-client), against a running server
                val client = HttpClient(Kuicksilver)
                println(client.get(url).bodyAsText())
                client.close()
                assertEquals(1, served.value)
            } finally {
                server.stopSuspend(100, 1000)
            }
        }

    @Test fun clientSample() {
        // guide:ktor:client
        val client =
            HttpClient(Kuicksilver) {
                engine {
                    http3 { discovery = Http3Discovery.Auto } // the default: TCP first, HTTP/3 after Alt-Svc
                }
                install(HttpTimeout) {
                    connectTimeoutMillis = 5_000
                    socketTimeoutMillis = 15_000
                }
            }
        client.use {
            val config = it.engine.config as KuicksilverEngineConfig
            assertEquals(Http3Discovery.Auto, config.http3.discovery)
        }
        val currentPin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val backupPin = "sha256/u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s="
        val cdnPin = "sha256/zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMw="
        // guide:ktor:pinning
        val pinned =
            HttpClient(Kuicksilver) {
                engine {
                    tls {
                        pins {
                            add("api.example.com", currentPin, backupPin) // "sha256/<base64>": your server's key and a backup
                            add("**.cdn.example.com", cdnPin) // OkHttp's patterns: *. one label, **. any number
                        }
                    }
                }
            }
        pinned.use {
            val config = it.engine.config as KuicksilverEngineConfig
            val api = config.tls.pins.pinsFor("API.example.com")
            assertEquals(setOf(SpkiSha256.parse(currentPin), SpkiSha256.parse(backupPin)), api)
            assertEquals(setOf(SpkiSha256.parse(cdnPin)), config.tls.pins.pinsFor("a.b.cdn.example.com"))
            assertTrue(
                config.tls.pins
                    .pinsFor("example.com")
                    .isEmpty(),
            )
        }
        // guide:ktor:pinning-every-host
        val single =
            HttpClient(Kuicksilver) {
                engine {
                    tls {
                        trust =
                            TrustConfig.Pinned(
                                setOf(SpkiSha256.parse(currentPin), SpkiSha256.parse(backupPin)),
                                base = TrustConfig.Platform, // the chain is still verified; the pin comes on top
                            )
                    }
                }
            }
        single.use {
            val config = it.engine.config as KuicksilverEngineConfig
            assertTrue(config.tls.trust is TrustConfig.Pinned)
        }
        val ca = File.createTempFile("guide-ca", ".pem")
        try {
            val base64 =
                java.util.Base64
                    .getMimeEncoder()
                    .encodeToString(TestCerts.testCa)
            ca.writeText("-----BEGIN CERTIFICATE-----\n$base64\n-----END CERTIFICATE-----\n")
            val caFile = ca.path
            // guide:ktor:own-ca
            val internal =
                HttpClient(Kuicksilver) {
                    engine { tls { trust = TrustConfig.fromPemFile(caFile) } } // caFile: your CA's PEM file; fromPem(text) for text
                }
            internal.use {
                val config = it.engine.config as KuicksilverEngineConfig
                assertEquals(listOf(Certificate(TestCerts.testCa)), (config.tls.trust as TrustConfig.AnchoredCa).roots)
            }
        } finally {
            ca.delete()
        }
    }

    @Test fun echClientSample() =
        clientTest {
            val publishedEch =
                EchTestKeys.A
                    .substringAfter("-----BEGIN ECHCONFIG-----")
                    .substringBefore("-----END ECHCONFIG-----")
                    .lines()
                    .joinToString("")
            val dohPost: suspend (ByteArray) -> ByteArray = { throw kotlinx.io.IOException("no DNS in this sample") }
            // guide:ktor:ech-client
            val client =
                HttpClient(Kuicksilver) {
                    engine {
                        // the records' `ech`, through your DNS-over-HTTPS exchange (see "HTTPS records")
                        network { httpsRecords = HttpsRecordSource.Exchange(secure = true) { query -> dohPost(query) } }
                        tls { ech { configLists = mapOf("example.com" to EchConfigList.parseBase64(publishedEch)) } }
                    }
                }

            client.use { assertTrue(it.engine is KuicksilverEngine) }
        }
}
