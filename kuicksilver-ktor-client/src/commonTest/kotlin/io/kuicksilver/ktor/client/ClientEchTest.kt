// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.Url
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.copyAndClose
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeByteArray
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.readText
import io.kuicksilver.ktor.client.dns.HttpsEndpoint
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.client.h3.resendsAfterEarlyEchRejection
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.EchConfigList
import io.kuicksilver.tls.EchKey
import io.kuicksilver.tls.EchServerKeys
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsVersions
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import io.ktor.server.websocket.webSocket as serverWebSocket
import io.kuicksilver.ktor.server.Kuicksilver as KuicksilverServer

/**
 * Encrypted Client Hello in the client engine (RFC 9849, RFC 9848): the configuration of a host or of an HTTPS record's
 * endpoint is offered over TCP and QUIC, a rejection is retried once with the server's retry configurations (or without ECH
 * when it sent none), GREASE goes out otherwise, and an SVCB-reliant request never falls back to a connection without the
 * records. The server is the Kuicksilver engine with [EchTestKeys] (public_name `ech.wild.test`, which the test certificate
 * covers); its `sniSelector` records the server name of every ClientHello it handled: the inner name when it decrypted ECH,
 * the public_name when it did not.
 */
@OptIn(ExperimentalAtomicApi::class)
class ClientEchTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun listOf(pem: String): EchConfigList {
        val body = pem.substringAfter("-----BEGIN ECHCONFIG-----").substringBefore("-----END ECHCONFIG-----")
        return EchConfigList.parseBase64(body.lines().joinToString(""))
    }

    private val listA by lazy { listOf(EchTestKeys.A) }
    private val keyA get() = EchKey(EchTestKeys.A)
    private val keyB get() = EchKey(EchTestKeys.B)

    private val loopback: suspend (String, Int) -> List<TcpAddress> = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }

    private fun client(
        discovery: Http3Discovery? = null,
        more: KuicksilverEngineConfig.() -> Unit = {},
    ) = testClient(discovery, engine = {
        resolverForTest = loopback
        connectTimeout = 20.seconds
        more()
    })

    @Test fun hostConfigurationIsOfferedAndAcceptedOverTcp() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names)
            try {
                helloRelay(port) { relayPort, hellos ->
                    client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                        assertEquals("ok", c.get("https://server.test:$relayPort/").bodyAsText())
                    }
                    val hello = ClientHelloView.parse(withTimeout(10.seconds) { hellos.receive() })
                    // RFC 9849 section 6.1, outer rule 5: the outer SNI is the public_name; the real name is encrypted
                    assertEquals(EchTestKeys.PUBLIC_NAME, hello.serverName)
                    assertTrue(ECH_EXTENSION in hello.extensions)
                }
                assertEquals(listOf<String?>("server.test"), names.all(), "the server decrypted the inner ClientHello")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A configLists key is a host name, compared as host names compare: case and a trailing dot do not keep the configuration
     * from being offered (a mismatch would have sent GREASE with the name in the clear); two keys for one host are refused.
     */
    @Test fun configListKeysAreComparedAsHostNames() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names)
            try {
                helloRelay(port) { relayPort, hellos ->
                    client(more = { tls { ech { configLists = mapOf("Server.TEST." to listA) } } }).use { c ->
                        assertEquals("ok", c.get("https://server.test:$relayPort/").bodyAsText())
                    }
                    val hello = ClientHelloView.parse(withTimeout(10.seconds) { hellos.receive() })
                    assertEquals(EchTestKeys.PUBLIC_NAME, hello.serverName)
                }
                assertEquals(listOf<String?>("server.test"), names.all(), "the server decrypted the inner ClientHello")
            } finally {
                server.stopSuspend(0, 0)
            }
            val e =
                assertFailsWith<IllegalArgumentException> {
                    client(more = { tls { ech { configLists = mapOf("server.test" to listA, "SERVER.test." to listA) } } }).close()
                }
            assertTrue("server.test" in e.message!!, e.message)
        }

    /** RFC 9849 section 6.2.1: GREASE ECH on every connection without a configuration, by default; off when switched off. */
    @Test fun greaseByDefault() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                helloRelay(port) { relayPort, hellos ->
                    client().use { c -> assertEquals("ok", c.get("https://server.test:$relayPort/").bodyAsText()) }
                    val greased = ClientHelloView.parse(withTimeout(10.seconds) { hellos.receive() })
                    assertEquals("server.test", greased.serverName)
                    assertTrue(ECH_EXTENSION in greased.extensions, "GREASE encrypted_client_hello")
                    client(more = { tls { ech { grease = false } } }).use { c ->
                        assertEquals("ok", c.get("https://server.test:$relayPort/").bodyAsText())
                    }
                    val plain = ClientHelloView.parse(withTimeout(10.seconds) { hellos.receive() })
                    assertFalse(ECH_EXTENSION in plain.extensions)
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9849 section 6.1.6: the server rejects (another key), the client authenticates the public_name, aborts, and retries
     * once on a new connection with the retry configurations, which the server decrypts.
     */
    @Test fun rejectionIsRetriedOnceWithTheRetryConfigurationsOverTcp() =
        clientTest {
            val names = Names()
            val hits = AtomicInt(0)
            val (server, port) = echServer(EchServerKeys(listOf(keyB)), names, hits)
            try {
                client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                }
                assertEquals(listOf<String?>(EchTestKeys.PUBLIC_NAME, "server.test"), names.all())
                assertEquals(1, hits.load(), "the rejected connection carried no request")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * Per-host pins and ECH (M2 of the DX review): the rejected connection is authenticated for the public_name by the base
     * trust alone (RFC 9849 section 6.1.7), so neither the origin's pins nor the public_name's apply to it; the retry is held
     * to the origin's pins. Pinned wrong, the retry fails with the origin's PinMismatch after the rejection's handshake.
     */
    @Test fun negative_theEchRetryIsHeldToTheOriginsPins() =
        clientTest {
            val leaf = io.kuicksilver.tls.SpkiSha256(TestCerts.serverSpkiSha256)
            val wrong = io.kuicksilver.tls.SpkiSha256(ByteArray(32) { 7 })
            for (originPinned in listOf(true, false)) {
                val names = Names()
                val (server, port) = echServer(EchServerKeys(listOf(keyB)), names)
                try {
                    client(more = {
                        tls {
                            ech { configLists = mapOf("server.test" to listA) }
                            pins {
                                add("server.test", if (originPinned) leaf else wrong)
                                add(EchTestKeys.PUBLIC_NAME, wrong) // never consulted: the rejection is not the origin
                            }
                        }
                    }).use { c ->
                        if (originPinned) {
                            assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                        } else {
                            val e = assertFailsWith<Throwable> { c.get("https://server.test:$port/") }
                            val v = generateSequence(e) { it.cause }.filterIsInstance<io.kuicksilver.tls.TlsException.Verify>().first()
                            assertEquals("server.test", (v.reason as io.kuicksilver.tls.VerifyReason.PinMismatch).host, "$e")
                        }
                    }
                    assertEquals(listOf<String?>(EchTestKeys.PUBLIC_NAME, "server.test"), names.all().take(2), "rejected, then retried")
                } finally {
                    server.stopSuspend(0, 0)
                }
            }
        }

    /** RFC 9849 section 6.1.6: a server without ECH sends no retry configurations: "securely disabled", retried without ECH. */
    @Test fun negative_serverWithoutEchIsRetriedWithoutEch() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                }
                assertEquals(listOf<String?>(EchTestKeys.PUBLIC_NAME, "server.test"), names.all())
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * rv-plat13 m-2: RFC 9849 section 6.1.6 says a securely disabled answer gets a retry with ECH off, and a retry
     * that is rejected without retry configurations is one: the connection that answers it goes once more, with ECH off.
     */
    @Test fun negative_aRetrySecurelyDisabledGoesOnceMoreWithEchOff() =
        clientTest {
            val names = Names()
            // the first connection reaches a server with B's key, which rejects A and sends B's configuration; the retry
            // with it, and what follows, reach a server without ECH, which rejects it with nothing offered
            val (withEch, withEchPort) = echServer(EchServerKeys(listOf(keyB)), names)
            val (withoutEch, withoutEchPort) = echServer(null, names)
            val backend = AtomicInt(withEchPort)
            val retries = AtomicInt(0)
            val selector = SelectorManager(Dispatchers.IO)
            val listener = bindTcp(selector, "127.0.0.1", 0)
            val relayScope = kotlinx.coroutines.CoroutineScope(Dispatchers.IO + kotlinx.coroutines.SupervisorJob())
            val relaying =
                relayScope.launch {
                    while (true) {
                        val s = listener.accept()
                        launch {
                            s.use {
                                connectTcp(selector, InetSocketAddress("127.0.0.1", backend.load())).use { o ->
                                    coroutineScope {
                                        launch { runCatching { s.openReadChannel().copyAndClose(o.openWriteChannel(autoFlush = true)) } }
                                        runCatching { o.openReadChannel().copyAndClose(s.openWriteChannel(autoFlush = true)) }
                                    }
                                }
                            }
                        }.invokeOnCompletion { s.close() } // also one cancelled before it began
                    }
                }
            try {
                val port = (listener.localAddress as InetSocketAddress).port
                client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                    (c.engine as KuicksilverEngine).h1.echRetryForTest = {
                        if (retries.incrementAndFetch() == 1) backend.store(withoutEchPort)
                    }
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                }
                // the first offer rejected, the retry rejected without retry configurations, then ECH off under the origin's name
                assertEquals(listOf<String?>(EchTestKeys.PUBLIC_NAME, EchTestKeys.PUBLIC_NAME, "server.test"), names.all())
                assertEquals(2, retries.load(), "a retry with the retry configurations, then one with ECH off")
            } finally {
                relaying.cancel()
                listener.close()
                selector.close()
                withEch.stopSuspend(0, 0)
                withoutEch.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9849 section 6.1.6: "Clients SHOULD NOT accept "retry_config" in response to a connection initiated in response to
     * a "retry_config"": the server rotates its keys between the two connections, so the retry is rejected as well, and the
     * request fails with the rejection instead of a third connection ("If a client does not retry, it MUST report an error").
     */
    @Test fun negative_aRejectedRetryIsNotRetriedAgain() =
        clientTest {
            val names = Names()
            val keys = EchServerKeys(listOf(keyB))
            val rotated = AtomicInt(0)
            val (server, port) =
                echServer(keys, names, onHello = { if (rotated.incrementAndFetch() == 1) keys.rotate(listOf(keyA)) })
            try {
                client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                    val e = assertFailsWith<Throwable> { c.get("https://server.test:$port/") }
                    assertNotNull(echRejectionIn(e), "$e")
                }
                assertEquals(listOf<String?>(EchTestKeys.PUBLIC_NAME, EchTestKeys.PUBLIC_NAME), names.all())
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9849 section 6.1, rule 1: ECH is TLS 1.3 only. Under the default `versions = Tls12And13` (and when it is set
     * explicitly) a host configuration is taken, and the connections that offer it are TLS 1.3 only, to the origin and to a
     * proxy alike; the others keep TLS 1.2 (until 0.3.0 such a configuration was refused with TLS 1.2 allowed).
     */
    @Test fun negative_hostConfigurationMakesItsConnectionsTls13Only() {
        for (explicit in kotlin.collections.listOf(false, true)) {
            val config =
                KuicksilverEngineConfig().apply {
                    tls {
                        if (explicit) versions = TlsVersions.Tls12And13
                        ech { configLists = mapOf("server.test" to listA) }
                    }
                    proxies { tls { ech { configLists = mapOf("proxy.test" to listA) } } }
                }
            assertEquals(TlsVersions.Tls12And13, config.tls.versions)
            val offered =
                config.tlsConfigFor(
                    "server.test",
                    kotlin.collections.listOf("h2", "http/1.1"),
                    quic = false,
                    ech = EchRoute(listA).offer,
                )
            assertEquals(listA, offered.echConfigList)
            assertEquals(TlsVersions.Tls13, offered.versions, "an ECH offer never allows TLS 1.2")
            // securely disabled (no offer left), and another host: TLS 1.2 allowed again
            val plain =
                config.tlsConfigFor(
                    "other.test",
                    kotlin.collections.listOf("h2", "http/1.1"),
                    quic = false,
                    ech = EchRoute(null).offer,
                )
            assertNull(plain.echConfigList)
            assertEquals(TlsVersions.Tls12And13, plain.versions)
            // the retry of a rejection is part of the ECH route: TLS 1.3 only, with the retry configurations and without any
            // (securely disabled) alike
            val route = EchRoute(listA)
            val disabled = assertNotNull(route.rejected(route.offer, TlsException.EchRejected(null)))
            assertNull(disabled.list)
            val retry = config.tlsConfigFor("server.test", kotlin.collections.listOf("h2", "http/1.1"), quic = false, ech = disabled)
            assertNull(retry.echConfigList)
            assertEquals(TlsVersions.Tls13, retry.versions, "the secure-disable retry stays TLS 1.3 only")
            val proxy = config.proxyTlsConfigFor("proxy.test")
            assertEquals(listA, proxy.echConfigList)
            assertEquals(TlsVersions.Tls13, proxy.versions, "the proxy's own ECH offer never allows TLS 1.2")
            assertEquals(TlsVersions.Tls12And13, config.proxyTlsConfigFor("other-proxy.test").versions)
        }
        client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).close()
    }

    /**
     * Self-attack, RFC 9849 section 6.1: a server of an ECH host that speaks TLS 1.2 at most (here one that answers every
     * ClientHello with `protocol_version`, as such a server answers a TLS 1.3-only one). The request fails with that alert,
     * and every ClientHello that went out carried ECH (the real name never in the clear) and offered TLS 1.3 alone: no fallback
     * to TLS 1.2 or to a connection without ECH. The default client's own ClientHello offers TLS 1.3 and 1.2, nothing older.
     */
    @Test fun negative_echHostWithATls12OnlyServerFailsWithoutFallback() =
        clientTest {
            val selector = SelectorManager(Dispatchers.IO)
            val listener = bindTcp(selector, "127.0.0.1", 0)
            val hellos = Channel<ByteArray>(Channel.UNLIMITED)
            try {
                coroutineScope {
                    val stub =
                        launch {
                            while (true) {
                                val s = listener.accept()
                                launch {
                                    s.use {
                                        runCatching {
                                            hellos.send(readRecord(s.openReadChannel()))
                                            val out = s.openWriteChannel(autoFlush = true)
                                            out.writeByteArray(byteArrayOf(0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46))
                                            out.flush()
                                        }
                                    }
                                }.invokeOnCompletion { s.close() } // also one cancelled before it began
                            }
                        }
                    val port = (listener.localAddress as InetSocketAddress).port
                    client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                        val e = assertFailsWith<Throwable> { c.get("https://server.test:$port/") }
                        val alert = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                        assertEquals(70, alert?.code, "protocol_version in $e")
                    }
                    var count = 0
                    while (true) {
                        val hello = hellos.tryReceive().getOrNull() ?: break
                        count++
                        val view = ClientHelloView.parse(hello)
                        assertEquals(EchTestKeys.PUBLIC_NAME, view.serverName, "the real name never in the clear")
                        assertTrue(ECH_EXTENSION in view.extensions)
                        assertEquals(kotlin.collections.listOf(0x0304), view.supportedVersions, "TLS 1.3 alone with ECH")
                    }
                    assertTrue(count >= 1)
                    client().use { c -> assertFailsWith<Throwable> { c.get("https://server.test:$port/") } }
                    val plain = ClientHelloView.parse(withTimeout(10.seconds) { hellos.receive() })
                    assertEquals("server.test", plain.serverName)
                    assertEquals(kotlin.collections.listOf(0x0304, 0x0303), plain.supportedVersions, "the default: 1.3, then 1.2")
                    stub.cancel()
                }
            } finally {
                listener.close()
                selector.close()
            }
        }

    /**
     * A host configuration without a usable ECHConfig is refused when the engine is created: it would otherwise send the
     * host's name in the clear (GREASE) on every connection. The message says what is wrong with the list.
     */
    @Test fun negative_hostConfigurationWithoutUsableConfigIsRefused() {
        val other = byteArrayOf(0xfe.toByte(), 0x0c, 0, 3, 1, 2, 3)
        val unusable = EchConfigList.parse(byteArrayOf(0, other.size.toByte()) + other)
        val e =
            assertFailsWith<IllegalArgumentException> {
                client(more = { tls { ech { configLists = mapOf("server.test" to unusable) } } }).close()
            }
        assertTrue("server.test" in e.message!! && "no ECHConfig" in e.message!!, e.message)
        client(more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).close()
    }

    /**
     * Through an HTTP CONNECT proxy the TLS session inside the tunnel is the origin's, with the origin's ECH: the proxy hop
     * is plain TCP and carries no ClientHello of its own (it learns the origin's name from the CONNECT line anyway).
     */
    @Test fun echGoesInsideAConnectTunnel() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names)
            try {
                capturingTunnel(port) { proxyPort, connectLine, hello ->
                    testClient(engine = {
                        proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort"))
                        tls { ech { configLists = mapOf("server.test" to listA) } }
                    }).use { c -> assertEquals("ok", c.get("https://server.test:$port/").bodyAsText()) }
                    assertEquals("CONNECT server.test:$port HTTP/1.1", connectLine())
                    val h = ClientHelloView.parse(withTimeout(10.seconds) { hello.receive() })
                    assertEquals(EchTestKeys.PUBLIC_NAME, h.serverName)
                    assertTrue(ECH_EXTENSION in h.extensions)
                }
                assertEquals(listOf<String?>("server.test"), names.all(), "the server decrypted the inner ClientHello")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    @Test fun acceptedOverHttp3() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names)
            try {
                client(Http3Discovery.H3Only, more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                    val r = c.get("https://server.test:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                }
                assertEquals(listOf<String?>("server.test"), names.all())
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    @Test fun rejectionIsRetriedOnceOverHttp3() =
        h3Test {
            val names = Names()
            val hits = AtomicInt(0)
            val (server, port) = echServer(EchServerKeys(listOf(keyB)), names, hits)
            try {
                client(Http3Discovery.H3Only, more = { tls { ech { configLists = mapOf("server.test" to listA) } } }).use { c ->
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get("https://server.test:$port/").version)
                }
                assertEquals(listOf<String?>(EchTestKeys.PUBLIC_NAME, "server.test"), names.all())
                assertEquals(1, hits.load())
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * 0-RTT under ECH: the early data goes under the inner ClientHello's PSK (RFC 9849 section 6.1, outer rule 7 copies
     * `early_data` to the outer ClientHello). When the server then rejects ECH it handshakes on the outer ClientHello,
     * whose PSK is GREASE, and ignores the early data (RFC 8446 section 4.2.10): the request was not processed, and goes
     * once more on the retry connection with the retry configurations. Exactly one request reaches the application.
     */
    @Test fun earlyDataUnderARejectedEchIsSentAgainOnTheRetry() =
        h3Test {
            val names = Names()
            val hits = AtomicInt(0)
            val keys = EchServerKeys(listOf(keyA))
            // the server answers the rejected 0-RTT connection's ClientHello only once the client handed that connection to the
            // request (H3Pool.afterAcquireForTest): the rejection then reaches the request, not the connection's setup (whose
            // own retry would hide this path). The server issues tickets that allow 0-RTT, or there would be no early data.
            val requestHasConnection = CompletableDeferred<Unit>()
            val gateArmed = AtomicInt(0)
            val retries = kotlin.concurrent.atomics.AtomicReference(emptyList<Int>())
            val listener =
                object : KuicksilverEventListener() {
                    override fun retry(
                        request: io.ktor.client.request.HttpRequestData,
                        attempt: Int,
                        cause: Throwable,
                    ) {
                        while (true) {
                            val now = retries.load()
                            if (retries.compareAndSet(now, now + attempt)) break
                        }
                    }
                }
            val (server, port) =
                echServer(keys, names, hits, earlyData = true, onHello = { name ->
                    if (name == EchTestKeys.PUBLIC_NAME && gateArmed.compareAndSet(1, 0)) {
                        withTimeout(10.seconds) { requestHasConnection.await() }
                    }
                })
            try {
                client(Http3Discovery.H3Only, more = {
                    http3 { earlyData { enabled = true } }
                    tls { ech { configLists = mapOf("server.test" to listA) } }
                    observability { eventListener = listener }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                    // the ticket arrives after the handshake: wait for it, then forget the connection, so the next request
                    // resumes in 0-RTT (dropping it before the ticket came would leave nothing to resume with)
                    withTimeout(30.seconds) { while (engine.h3.ticketsForTest() == 0) yield() }
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    keys.rotate(listOf(keyB))
                    gateArmed.store(1)
                    engine.h3.afterAcquireForTest = { requestHasConnection.complete(Unit) }
                    val earlyRetries = engine.h3.echEarlyRetriesForTest.load()
                    retries.store(emptyList())
                    val r = c.get("https://server.test:$port/")
                    assertEquals("ok", r.bodyAsText())
                    assertTrue(requestHasConnection.isCompleted)
                    assertEquals(earlyRetries + 1, engine.h3.echEarlyRetriesForTest.load(), "the early request went again on the retry")
                    // a repeat on a new connection, as for a request the server did not process: the retry event and the
                    // diagnostics count it alike
                    assertEquals(listOf(2), retries.load(), "the retry event's attempt number")
                    assertEquals(2, r.kuicksilverDiagnostics?.attempts, "${r.kuicksilverDiagnostics}")
                }
                assertEquals(listOf<String?>("server.test", EchTestKeys.PUBLIC_NAME, "server.test"), names.all())
                assertEquals(2, hits.load(), "the early request was processed once, on the retry")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /** What a test of [afterEarlyRejection] acts on. */
    private class EarlyRejection(
        scope: CoroutineScope,
        val client: io.ktor.client.HttpClient,
        val url: String,
        val names: Names,
        val hits: AtomicInt,
        /** The server answers the rejected connection's ClientHello once it is completed. */
        val answer: CompletableDeferred<Unit>,
        /** The engine has the 0-RTT connection and waits for its handshake. */
        val waiting: CompletableDeferred<Unit>,
    ) : CoroutineScope by scope

    /**
     * A client with a ticket and a server that has just rotated its ECH keys from A to B, while the origin's HTTPS record
     * still has A: the next request finds a connection with 0-RTT keys whose handshake the engine waits for before it
     * chooses HTTP/3, and which the server rejects (RFC 9849 section 6.1.6) only once [EarlyRejection.answer] is
     * completed, so never within the connection's setup. [tcpToo]: the record's endpoint has TCP as well, while QUIC
     * is not known to work on the network (the race, with TCP only after HTTP/3 failed); else HTTP/3 alone.
     */
    private suspend fun afterEarlyRejection(
        tcpToo: Boolean,
        onRetry: (EchServerKeys) -> Unit = {},
        test: suspend EarlyRejection.() -> Unit,
    ) {
        val names = Names()
        val hits = AtomicInt(0)
        val keys = EchServerKeys(listOf(keyA))
        val armed = AtomicInt(0)
        val answer = CompletableDeferred<Unit>()
        val (server, port) =
            echServer(keys, names, hits, earlyData = true, onHello = { name ->
                if (name == EchTestKeys.PUBLIC_NAME && armed.compareAndSet(1, 2)) {
                    withTimeout(20.seconds) { answer.await() }
                }
            })
        try {
            val name = "_$port._https.server.test"
            val rec = record(name, "server.test", "h3", ech = listA.bytes, noDefaultAlpn = !tcpToo)
            client(if (tcpToo) Http3Discovery.Auto else Http3Discovery.H3Only, more = {
                http3 {
                    earlyData { enabled = true }
                    expert { raceHeadStart = RaceHeadStart.NoRace }
                }
                network {
                    httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() }
                }
            }).use { c ->
                val engine = c.engine as KuicksilverEngine
                assertEquals(HttpProtocolVersion.HTTP_3_0, c.get("https://server.test:$port/").version, "tcp too: $tcpToo")
                withTimeout(30.seconds) { while (engine.h3.ticketsForTest() == 0) yield() }
                engine.h3.dropConnectionsForTest().forEach { it.close() }
                keys.rotate(listOf(keyB))
                // forgets that QUIC worked here, not that the address answered (a new network forgets both, and the next setup
                // would wait for its handshake itself)
                engine.altSvcLock.withLock { engine.brokenAltSvc.clear(null) }
                armed.store(1)
                val waiting = CompletableDeferred<Unit>()
                val setups = AtomicInt(0)
                engine.h3.beforeSetupForTest = { if (setups.incrementAndFetch() == 2) onRetry(keys) }
                engine.h3.setupDoneForTest = { waiting.complete(Unit) }
                coroutineScope { EarlyRejection(this, c, "https://server.test:$port/", names, hits, answer, waiting).test() }
            }
        } finally {
            server.stopSuspend(0, 0)
        }
    }

    /**
     * RFC 9849 section 6.1.6, "SHOULD retry the handshake with a new transport connection using the retry configurations",
     * also when the rejection ends a 0-RTT connection the engine has from the pool already and waits for: at an HTTPS record's
     * endpoint with HTTP/3 alone, and in the race on a network where QUIC is not confirmed. The call is answered over HTTP/3.
     */
    @Test fun aConnectionTheEngineWaitsForIsRetriedWithTheRetryConfigurations() =
        h3Test {
            for (tcpToo in listOf(false, true)) {
                afterEarlyRejection(tcpToo) {
                    val call = async { client.get(url) }
                    withTimeout(20.seconds) { waiting.await() }
                    answer.complete(Unit)
                    val r = withTimeout(40.seconds) { call.await() }
                    assertEquals("ok", r.bodyAsText())
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version, "tcp too: $tcpToo")
                    assertEquals(
                        listOf<String?>("server.test", EchTestKeys.PUBLIC_NAME, "server.test"),
                        names.all(),
                        "tcp too: $tcpToo",
                    )
                    assertEquals(2, hits.load(), "each request processed once")
                    // the engine's own wait saw the rejection, not a request sent early on the connection
                    assertEquals(0, (client.engine as KuicksilverEngine).h3.echEarlyRetriesForTest.load(), "tcp too: $tcpToo")
                }
            }
        }

    /** The retry is rejected with a retry configuration too: it is not taken (section 6.1.6, SHOULD NOT), and the call fails. */
    @Test fun negative_aRejectedRetryOfAnAwaitedConnectionIsNotRetriedAgain() =
        h3Test {
            afterEarlyRejection(tcpToo = false, onRetry = { it.rotate(listOf(keyA)) }) {
                val call = async { runCatching { client.get(url) } }
                withTimeout(20.seconds) { waiting.await() }
                answer.complete(Unit)
                val r = withTimeout(40.seconds) { call.await() }
                assertNotNull(echRejectionIn(r.exceptionOrNull()), "$r")
                assertEquals(
                    listOf<String?>("server.test", EchTestKeys.PUBLIC_NAME, EchTestKeys.PUBLIC_NAME),
                    names.all(),
                    "no third ECH connection",
                )
                assertEquals(1, hits.load(), "only the first request was processed")
            }
        }

    /** A call cancelled while it waits for that handshake leaves no trace: the next call makes its own way. */
    @Test fun negative_aCallCancelledInThatWaitDoesNotRetry() =
        h3Test {
            afterEarlyRejection(tcpToo = false) {
                var request: Job? = null
                val call = async { runCatching { client.get(url) { request = executionContext } } }
                withTimeout(20.seconds) { waiting.await() }
                val rejected = (client.engine as KuicksilverEngine).h3.connectionsForTest().single()
                call.cancel()
                answer.complete(Unit)
                val end = withTimeout(20.seconds) { rejected.quic.closed.await() }
                assertNotNull(echRejectionIn(end), "$end")
                // the call's caller returns at once; what the engine runs for it are children of the request's job
                withTimeout(20.seconds) {
                    call.join()
                    assertNotNull(request).children.toList().joinAll()
                }
                val tillThen = listOf<String?>("server.test", EchTestKeys.PUBLIC_NAME)
                assertEquals(tillThen, names.all(), "no connection of the cancelled call's after the rejected one")

                // the rejected connection has ended, so this call makes its own: with the record's offer, then with the retry's
                val r = withTimeout(40.seconds) { client.get(url) }
                assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                assertEquals(tillThen + listOf(EchTestKeys.PUBLIC_NAME, "server.test"), names.all(), "its own two connections")
                assertEquals(2, hits.load(), "the first request and the last")
            }
        }

    /**
     * rv-plat14 MINOR-2, RFC 9849 section 6.1.6: "Clients SHOULD NOT accept "retry_config" in response to a connection
     * initiated in response to a "retry_config"", for every request on such a connection. R1's early request on C1 (offer
     * A) is rejected with B's configuration and goes again on C2, which offers B; R2, another call, joins C2 and sends early
     * too; the server rotated to A meanwhile and rejects C2 with A's configuration. Neither request takes it: both fail,
     * and no third connection is made. The client keeps two tickets, from two full handshakes (SessionCache's test
     * hooks), so that C2 is resumed in 0-RTT as C1 is.
     */
    @Test fun negative_aSecondEarlyRequestOnARejectedRetryTakesNoRetryConfiguration() =
        h3Test {
            val names = Names()
            val hits = AtomicInt(0)
            val keys = EchServerKeys(listOf(keyA))
            val armed = AtomicInt(0)
            val publics = AtomicInt(0)
            val acquired = AtomicInt(0)
            val setups = AtomicInt(0)
            val c1Held = CompletableDeferred<Unit>()
            val c2Held = CompletableDeferred<Unit>()
            val r1OnC2 = CompletableDeferred<Unit>()
            val r1Done = CompletableDeferred<Unit>()
            val (server, port) =
                echServer(keys, names, hits, earlyData = true, onHello = { name ->
                    // the server's answer to each rejected connection waits until the requests are on it
                    if (armed.load() == 1 && name == EchTestKeys.PUBLIC_NAME) {
                        when (publics.addAndFetch(1)) {
                            1 -> withTimeout(10.seconds) { c1Held.await() }
                            2 -> withTimeout(10.seconds) { c2Held.await() }
                        }
                    }
                })
            try {
                client(Http3Discovery.H3Only, more = {
                    http3 { earlyData { enabled = true } }
                    tls { ech { configLists = mapOf("server.test" to listA) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    engine.h3.directTicketsForTest.quicTicketsKeptForTest = 2
                    // two full handshakes, a ticket each: the first one's is parked while the second is made
                    val cache = engine.h3.directTicketsForTest
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                    withTimeout(30.seconds) { while (engine.h3.ticketsForTest() == 0) yield() }
                    val first = cache.parkForTest()
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                    withTimeout(30.seconds) { while (engine.h3.ticketsForTest() == 0) yield() }
                    cache.restoreForTest(first)
                    assertEquals(2, engine.h3.ticketsForTest(), "two tickets, one for each resumed connection")
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    keys.rotate(listOf(keyB))
                    armed.store(1)
                    // C2's setup (the third after the first request's and C1's): the server holds A only from then on
                    engine.h3.beforeSetupForTest = { if (setups.addAndFetch(1) == 2) keys.rotate(listOf(keyA)) }
                    // R2, on C2, lets the server answer C2 and goes on only once R1 has settled: an offer R1 took away from
                    // C2 would leave R2 resending (on a third connection, offering A, which the server accepts)
                    engine.h3.afterAcquireForTest = {
                        when (acquired.addAndFetch(1)) {
                            1 -> {
                                c1Held.complete(Unit)
                            }

                            2 -> {
                                r1OnC2.complete(Unit)
                            }

                            3 -> {
                                c2Held.complete(Unit)
                                withTimeout(15.seconds) { r1Done.await() }
                            }
                        }
                    }
                    coroutineScope {
                        val r1 = async { runCatching { c.get("https://server.test:$port/r1").bodyAsText() }.also { r1Done.complete(Unit) } }
                        val r2 =
                            async {
                                withTimeout(15.seconds) { r1OnC2.await() }
                                runCatching { c.get("https://server.test:$port/r2").bodyAsText() }
                            }
                        val a = withTimeout(40.seconds) { r1.await() }
                        val b = withTimeout(40.seconds) { r2.await() }
                        assertNotNull(echRejectionIn(a.exceptionOrNull()), "R1 fails with C2's rejection: $a")
                        assertNotNull(echRejectionIn(b.exceptionOrNull()), "R2 fails with C2's rejection, takes no retry configuration: $b")
                    }
                    assertEquals(3, acquired.load(), "R1 on C1 and C2, R2 on C2")
                }
                assertEquals(
                    listOf<String?>("server.test", "server.test", EchTestKeys.PUBLIC_NAME, EchTestKeys.PUBLIC_NAME),
                    names.all(),
                    "no third ECH connection",
                )
                assertEquals(2, hits.load(), "only the warm-up requests were processed")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * rv-plat15 n-1: the retry connection's ECH offer is on its entry before its setup releases the requests waiting for
     * it. R1's early request on C1 (offer A) is rejected with B's configuration and goes again on C2, which offers B; R2
     * comes while C2 is set up. R1's setup is then held, after it released the waiters, until R2 has settled: R2 sends
     * early on C2, the server (rotated to A) rejects it with A's configuration, and R2 must take none of it (RFC 9849
     * section 6.1.6), though R1's setup has gone no further. Before, the offer was stored only after that point: R2 read
     * none, took A's configuration, and went again on a third connection, which the server accepted.
     */
    @Test fun negative_aRequestReleasedByARetrySetupSeesItsOffer() =
        h3Test {
            val names = Names()
            val hits = AtomicInt(0)
            val keys = EchServerKeys(listOf(keyA))
            val armed = AtomicInt(0)
            val publics = AtomicInt(0)
            val acquired = AtomicInt(0)
            val setups = AtomicInt(0)
            val done = AtomicInt(0)
            val c1Held = CompletableDeferred<Unit>()
            val c2Held = CompletableDeferred<Unit>()
            val c2Started = CompletableDeferred<Unit>()
            val r2Done = CompletableDeferred<Unit>()
            val (server, port) =
                echServer(keys, names, hits, earlyData = true, onHello = { name ->
                    // the server's answer to each rejected connection waits until a request is on it
                    if (armed.load() == 1 && name == EchTestKeys.PUBLIC_NAME) {
                        when (publics.addAndFetch(1)) {
                            1 -> withTimeout(10.seconds) { c1Held.await() }
                            2 -> withTimeout(10.seconds) { c2Held.await() }
                        }
                    }
                })
            try {
                client(Http3Discovery.H3Only, more = {
                    http3 { earlyData { enabled = true } }
                    tls { ech { configLists = mapOf("server.test" to listA) } }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    engine.h3.directTicketsForTest.quicTicketsKeptForTest = 2
                    // two full handshakes, a ticket each: the first one's is parked while the second is made
                    val cache = engine.h3.directTicketsForTest
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                    withTimeout(30.seconds) { while (engine.h3.ticketsForTest() == 0) yield() }
                    val first = cache.parkForTest()
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                    withTimeout(30.seconds) { while (engine.h3.ticketsForTest() == 0) yield() }
                    cache.restoreForTest(first)
                    assertEquals(2, engine.h3.ticketsForTest(), "two tickets, one for each resumed connection")
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    keys.rotate(listOf(keyB))
                    armed.store(1)
                    // C2's setup: the server holds A only from then on, and R2 may come
                    engine.h3.beforeSetupForTest = {
                        if (setups.addAndFetch(1) == 2) {
                            keys.rotate(listOf(keyA))
                            c2Started.complete(Unit)
                        }
                    }
                    // C2's setup, its waiters released, goes no further until R2 has settled
                    engine.h3.setupDoneForTest = { if (done.addAndFetch(1) == 2) withTimeout(15.seconds) { r2Done.await() } }
                    // R1 on C1 lets the server answer C1; R2 on C2 lets it answer C2
                    engine.h3.afterAcquireForTest = {
                        when (acquired.addAndFetch(1)) {
                            1 -> c1Held.complete(Unit)
                            2 -> c2Held.complete(Unit)
                        }
                    }
                    coroutineScope {
                        val r1 = async { runCatching { c.get("https://server.test:$port/r1").bodyAsText() } }
                        val r2 =
                            async {
                                withTimeout(15.seconds) { c2Started.await() }
                                runCatching { c.get("https://server.test:$port/r2").bodyAsText() }.also { r2Done.complete(Unit) }
                            }
                        val b = withTimeout(40.seconds) { r2.await() }
                        assertNotNull(echRejectionIn(b.exceptionOrNull()), "R2 fails with C2's rejection, takes no retry configuration: $b")
                        val a = withTimeout(40.seconds) { r1.await() }
                        assertTrue(a.isFailure, "R1, on a retry, takes no retry configuration either: $a")
                    }
                }
                assertEquals(2, hits.load(), "only the warm-up requests were processed")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    private fun record(
        owner: String,
        target: String,
        vararg alpn: String,
        ech: ByteArray?,
        noDefaultAlpn: Boolean = false,
    ) = SvcbRecord(1, target, alpn.toList(), noDefaultAlpn, null, emptyList(), emptyList(), 300, owner, ech)

    /** RFC 9848 section 3: an HTTPS record's `ech` is offered on the connection to its endpoint (HTTP/3 only: no-default-alpn). */
    @Test fun httpsRecordEchIsOffered() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names)
            try {
                val name = "_$port._https.server.test"
                val source =
                    HttpsRecordsForTest { n ->
                        if (n ==
                            name
                        ) {
                            listOf(record(name, "server.test", "h3", ech = listA.bytes, noDefaultAlpn = true))
                        } else {
                            emptyList()
                        }
                    }
                client(Http3Discovery.Auto, more = { network { httpsRecords = source } }).use { c ->
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get("https://server.test:$port/").version)
                }
                assertEquals(listOf<String?>("server.test"), names.all())
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9848 section 5.1: every endpoint has `ech`, so the client is SVCB-reliant: when the endpoint cannot be reached the
     * request fails, and the origin (which answers over TCP without ECH) is never tried. The same records without `ech` let
     * the request fall back to the origin, as an SVCB-optional client does (RFC 9460 section 3).
     */
    @Test fun negative_echReliantRequestNeverFallsBackToTheOrigin() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                // the endpoint's name resolves to nothing: no connection can be set up there
                val resolver: suspend (String, Int) -> List<TcpAddress> = { h, p -> if (h == "gone.test") emptyList() else loopback(h, p) }
                for (ech in listOf(listA.bytes, null)) {
                    val source =
                        HttpsRecordsForTest { n ->
                            if (n ==
                                name
                            ) {
                                listOf(record(name, "gone.test", "http/1.1", ech = ech))
                            } else {
                                emptyList()
                            }
                        }
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = resolver
                        connectTimeout = 20.seconds
                        network { httpsRecords = source }
                    }).use { c ->
                        if (ech != null) {
                            assertFailsWith<Throwable> { c.get("https://server.test:$port/") }
                        } else {
                            assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                        }
                    }
                }
                assertEquals(listOf<String?>("server.test"), names.all(), "only the SVCB-optional request reached the origin")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9848 sections 5.1 and 5.3 on the `Auto` paths that go over TCP alone: an Alt-Svc store that is behind, the
     * `http3 { allowed }` kill switch and `http3 { enabled = false }`. Each still resolves the origin's HTTPS records
     * before any ClientHello, and an SVCB-reliant request (every endpoint has `ech`) never goes to the origin without ECH:
     * before, these paths sent the origin's name in a ClientHello without ECH and never asked for the records.
     */
    @Test fun negative_aTcpOnlyAutoPathResolvesTheRecordsAndKeepsEch() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                val resolver: suspend (String, Int) -> List<TcpAddress> = { h, p -> if (h == "gone.test") emptyList() else loopback(h, p) }
                val inner = InMemoryAltSvcStore()
                val throwing =
                    object : AltSvcStore by inner {
                        override var networkId: String?
                            get() = inner.networkId
                            set(_) = error("store unavailable")
                    }
                val paths: List<Pair<String, KuicksilverEngineConfig.() -> Unit>> =
                    listOf(
                        "store behind" to {
                            network { networkId = { "wifi" } }
                            http3 { altSvcStore = throwing }
                        },
                        "kill switch" to { http3 { allowed = { false } } },
                        "HTTP/3 off" to { http3 { enabled = false } },
                    )
                for ((path, more) in paths) {
                    val asked = AtomicInt(0)
                    val source =
                        HttpsRecordsForTest { n ->
                            asked.incrementAndFetch()
                            if (n == name) listOf(record(name, "gone.test", "http/1.1", ech = listA.bytes)) else emptyList()
                        }
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = resolver
                        connectTimeout = 20.seconds
                        network { httpsRecords = source }
                        more()
                    }).use { c ->
                        assertFailsWith<Throwable>(path) { c.get("https://server.test:$port/") }
                    }
                    assertTrue(asked.load() >= 1, "$path: the records were not asked for")
                }
                assertEquals(emptyList(), names.all(), "a TCP-only path reached the origin without ECH")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9460 section 8 over TCP alone: a record whose every ALPN needs QUIC is incompatible and ignored, so it neither
     * makes a request SVCB-optional nor SVCB-reliant (RFC 9848 section 5.1, RFC 9460 section 3 steps 4 and 5). With an
     * `h3`-only record without `ech` beside a TCP record with `ech`, the request is SVCB-reliant and never reaches the
     * origin without ECH; with `h3`-only records alone, SVCB resolution failed and the request goes to the origin. Before,
     * `h3` counted as usable over TCP alone: the first case reached the origin without ECH, the second failed.
     */
    @Test fun negative_overTcpAloneQuicOnlyRecordsAreIgnored() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                val resolver: suspend (String, Int) -> List<TcpAddress> = { h, p -> if (h == "gone.test") emptyList() else loopback(h, p) }
                val offs: List<Pair<String, KuicksilverEngineConfig.() -> Unit>> =
                    listOf(
                        "kill switch" to { http3 { allowed = { false } } },
                        "HTTP/3 off" to { http3 { enabled = false } },
                    )
                for ((off, more) in offs) {
                    fun client(vararg rs: SvcbRecord) =
                        testClient(Http3Discovery.Auto, engine = {
                            resolverForTest = resolver
                            connectTimeout = 20.seconds
                            network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) rs.toList() else emptyList() } }
                            more()
                        })
                    // reliant: the only compatible record has ech
                    client(
                        record(name, "gone.test", "h3", ech = null, noDefaultAlpn = true),
                        record(name, "gone.test", "h2", ech = listA.bytes),
                    ).use { c -> assertFailsWith<Throwable>(off) { c.get("https://server.test:$port/") } }
                    assertEquals(emptyList(), names.all(), "$off: an SVCB-reliant request reached the origin without ECH")
                    // optional: no compatible record, so the origin as without records
                    client(record(name, "gone.test", "h3", ech = listA.bytes, noDefaultAlpn = true)).use { c ->
                        assertEquals("ok", c.get("https://server.test:$port/").bodyAsText(), off)
                    }
                    assertEquals(listOf<String?>("server.test"), names.all(), "$off: the origin was not reached")
                    names.clear()
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A request over TCP alone that a record's TCP endpoint serves still says why it is not on HTTP/3: the fallback reason
     * of the TCP-only path (`http3 { enabled = false }`: Configuration; the kill switch: Http3Disabled; a store that is
     * behind: Configuration), not null, which means HTTP/3. Before, the records' path dropped it.
     */
    @Test fun negative_aRecordsTcpEndpointKeepsTheFallbackReason() =
        clientTest {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                val inner = InMemoryAltSvcStore()
                val throwing =
                    object : AltSvcStore by inner {
                        override var networkId: String?
                            get() = inner.networkId
                            set(_) = error("store unavailable")
                    }
                val paths: List<Triple<String, FallbackReason, KuicksilverEngineConfig.() -> Unit>> =
                    listOf(
                        Triple("HTTP/3 off", FallbackReason.Configuration, { http3 { enabled = false } }),
                        Triple("kill switch", FallbackReason.Http3Disabled, { http3 { allowed = { false } } }),
                        Triple("store behind", FallbackReason.Configuration, {
                            network { networkId = { "wifi" } }
                            http3 { altSvcStore = throwing }
                        }),
                    )
                for ((path, fallback, more) in paths) {
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = loopback
                        network {
                            httpsRecords =
                                HttpsRecordsForTest { n ->
                                    if (n ==
                                        name
                                    ) {
                                        listOf(record(name, "tcp.test", "http/1.1", ech = null))
                                    } else {
                                        emptyList()
                                    }
                                }
                        }
                        more()
                    }).use { c ->
                        val r = c.get("https://server.test:$port/")
                        assertEquals("ok", r.bodyAsText(), path)
                        val d = assertNotNull(r.kuicksilverDiagnostics, path)
                        assertEquals(ProtocolReason.HttpsRecord, d.reason, path)
                        assertEquals(fallback, d.fallback, path)
                    }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /** A WebSocket round trip on [c] to [url]: the echo of "x", and the protocol it went over. */
    private suspend fun wsRoundTrip(
        c: io.ktor.client.HttpClient,
        url: String,
    ): HttpProtocolVersion? {
        var protocol: HttpProtocolVersion? = null
        c.webSocket(url) {
            protocol = call.response.kuicksilverDiagnostics?.protocol
            send(
                io.ktor.websocket.Frame
                    .Text("x"),
            )
            assertEquals("x", (withTimeout(10.seconds) { incoming.receive() } as io.ktor.websocket.Frame.Text).readText())
        }
        return protocol
    }

    /**
     * RFC 9460 section 3 and RFC 9220 for a WebSocket through an ECH-reliant record's endpoint: an endpoint with no TCP
     * side for this request (H3Only, or `no-default-alpn`) is opened over QUIC, and the WebSocket goes there over HTTP/3
     * once its SETTINGS allow Extended CONNECT, in every mode, with ECH. Before, a WebSocket took such an endpoint only
     * on a pooled connection that already allowed Extended CONNECT, so a first one never did: it failed with "no endpoint
     * ... could be reached" without a single ClientHello.
     */
    @Test fun negative_aWebSocketOpensAQuicOnlyRecordEndpoint() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names, webSocket = true)
            try {
                val name = "_$port._https.server.test"
                val cases: List<Triple<Http3Discovery, SvcbRecord, Boolean>> =
                    listOf(
                        Triple(Http3Discovery.H3Only, record(name, "alt.test", "h3", "h2", ech = listA.bytes), true),
                        Triple(Http3Discovery.H3Only, record(name, "alt.test", "h3", ech = listA.bytes, noDefaultAlpn = true), true),
                        Triple(Http3Discovery.Preferred, record(name, "alt.test", "h3", ech = listA.bytes, noDefaultAlpn = true), true),
                        Triple(Http3Discovery.Auto, record(name, "alt.test", "h3", ech = listA.bytes, noDefaultAlpn = true), true),
                        // with a TCP side the WebSocket takes it (HTTP/1.1 Upgrade, RFC 9220 needs a connection first)
                        Triple(Http3Discovery.Preferred, record(name, "alt.test", "h3", "h2", ech = listA.bytes), false),
                        Triple(Http3Discovery.Auto, record(name, "alt.test", "h3", "h2", ech = listA.bytes), false),
                    )
                for ((mode, rec, overQuic) in cases) {
                    val asked = Names()
                    testClient(mode, engine = {
                        resolverForTest = { h, p ->
                            asked.add(h)
                            loopback(h, p)
                        }
                        connectTimeout = 20.seconds
                        network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                    }, block = { install(io.ktor.client.plugins.websocket.WebSockets) }).use { c ->
                        val protocol = wsRoundTrip(c, "wss://server.test:$port/ws")
                        val case = "$mode ${rec.alpn} noDefaultAlpn=${rec.noDefaultAlpn}"
                        assertEquals(if (overQuic) HttpProtocolVersion.HTTP_3_0 else HttpProtocolVersion.HTTP_1_1, protocol, case)
                        assertTrue("alt.test" in asked.all(), "$case: the endpoint was not resolved")
                    }
                    val seen = names.all()
                    assertTrue(seen.isNotEmpty() && seen.all { it == "server.test" }, "$mode: not over ECH to the endpoint: $seen")
                    names.clear()
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9220 section 3 and RFC 9460 section 3: an endpoint whose SETTINGS do not allow Extended CONNECT cannot carry a
     * WebSocket, so the next endpoint is tried, as for one that could not be connected to.
     */
    @Test fun negative_anEndpointWithoutExtendedConnectIsFollowedByTheNext() =
        h3Test {
            val namesNo = Names()
            val namesOk = Names()
            val (no, portNo) = echServer(EchServerKeys(listOf(keyA)), namesNo, webSocket = true, overHttp3 = false)
            val (ok, portOk) = echServer(EchServerKeys(listOf(keyA)), namesOk, webSocket = true)
            try {
                val name = "_$portNo._https.server.test"
                val records =
                    listOf(
                        SvcbRecord(
                            1,
                            "alt.test",
                            kotlin.collections.listOf("h3"),
                            true,
                            portNo,
                            emptyList(),
                            emptyList(),
                            300,
                            name,
                            listA.bytes,
                        ),
                        SvcbRecord(
                            2,
                            "alt.test",
                            kotlin.collections.listOf("h3"),
                            true,
                            portOk,
                            emptyList(),
                            emptyList(),
                            300,
                            name,
                            listA.bytes,
                        ),
                    )
                testClient(Http3Discovery.H3Only, engine = {
                    resolverForTest = loopback
                    connectTimeout = 20.seconds
                    network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) records else emptyList() } }
                }, block = { install(io.ktor.client.plugins.websocket.WebSockets) }).use { c ->
                    assertEquals(HttpProtocolVersion.HTTP_3_0, wsRoundTrip(c, "wss://server.test:$portNo/ws"))
                }
                assertEquals(listOf<String?>("server.test"), namesNo.all(), "the first endpoint was tried")
                assertEquals(listOf<String?>("server.test"), namesOk.all(), "the second endpoint carried it")
            } finally {
                no.stopSuspend(0, 0)
                ok.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9220 section 3: a WebSocket waits for the endpoint's SETTINGS only while its connection lives. One closed before
     * SETTINGS came moves the WebSocket on at once (here to the origin), not after a further connect timeout; the wait
     * stands within the connect timeout the handshake started.
     */
    @Test fun negative_anEndpointClosedBeforeSettingsIsLeftAtOnce() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(null, names, webSocket = true)
            // QUIC with h3, but no HTTP/3: the connection closes after the handshake without SETTINGS
            val quic = quicServer("h3")
            val accepted = AtomicInt(0)
            val serving = kotlinx.coroutines.CoroutineScope(Dispatchers.Default + kotlinx.coroutines.SupervisorJob())
            serving.launch {
                while (true) {
                    val conn = acceptUnlessCancelled { quic.accept() }
                    accepted.incrementAndFetch()
                    launch {
                        // the client's first stream (its control stream) says its handshake completed
                        conn.acceptStream()
                        conn.close(0x100, "")
                    }
                }
            }
            try {
                val name = "_$port._https.server.test"
                val rec =
                    SvcbRecord(
                        1,
                        "ep.test",
                        kotlin.collections.listOf("h3"),
                        true,
                        quic.localAddress.port,
                        emptyList(),
                        emptyList(),
                        300,
                        name,
                        null,
                    )
                testClient(Http3Discovery.Auto, engine = {
                    resolverForTest = loopback
                    connectTimeout = 8.seconds
                    network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                }, block = { install(io.ktor.client.plugins.websocket.WebSockets) }).use { c ->
                    val m =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    assertEquals(HttpProtocolVersion.HTTP_1_1, wsRoundTrip(c, "wss://server.test:$port/ws"))
                    val took = m.elapsedNow()
                    assertTrue(accepted.load() > 0, "the endpoint was not tried")
                    assertTrue(took < 4.seconds, "the WebSocket waited for SETTINGS on a closed connection: $took")
                }
            } finally {
                serving.coroutineContext[kotlinx.coroutines.Job]?.cancel()
                quic.close()
                server.stopSuspend(0, 0)
            }
        }

    /**
     * BrokenAltSvc marks HTTP/3 broken only where TCP worked: an endpoint reached over QUIC alone (H3Only, or a
     * `no-default-alpn` record) that failed once, its name not resolving or its handshake failing, is tried again by the
     * next request, which goes through once it works. Before, the one failure marked it broken for 5 minutes (doubling up to
     * 2 days), and every request to the ECH-reliant origin failed at once with "is marked broken", no ClientHello sent.
     */
    @Test fun negative_oneFailureOfAQuicOnlyEndpointBlocksNoLaterRequest() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names, webTransport = true)
            try {
                val name = "_$port._https.server.test"
                val rec = record(name, "ep.test", "h3", ech = listA.bytes, noDefaultAlpn = true)
                val cases: List<Triple<String, Http3Discovery, (Int, Int) -> List<TcpAddress>>> =
                    listOf(
                        Triple("H3Only, no answer", Http3Discovery.H3Only, { n, p -> if (n == 1) emptyList() else loopback4(p) }),
                        Triple("Auto, no answer", Http3Discovery.Auto, { n, p -> if (n == 1) emptyList() else loopback4(p) }),
                        // an address no server answers QUIC on: the connection fails within the connect timeout
                        Triple("H3Only, no handshake", Http3Discovery.H3Only, { n, p ->
                            if (n == 1) listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p)) else loopback4(p)
                        }),
                    )
                for ((case, mode, answer) in cases) {
                    val lookups = AtomicInt(0)
                    testClient(mode, engine = {
                        resolverForTest = { h, p -> if (h == "ep.test") answer(lookups.incrementAndFetch(), p) else loopback(h, p) }
                        connectTimeout = 3.seconds
                        network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                    }).use { c ->
                        val e = assertFailsWith<kotlinx.io.IOException>(case) { c.get("https://server.test:$port/") }
                        assertTrue("RFC 9848 section 5.1" in e.message.orEmpty(), "$case: ${e.message}")
                        repeat(2) {
                            val r = c.get("https://server.test:$port/")
                            assertEquals("ok", r.bodyAsText(), case)
                            assertEquals(HttpProtocolVersion.HTTP_3_0, r.version, case)
                        }
                    }
                    assertEquals(listOf<String?>("server.test"), names.all().distinct(), case)
                    names.clear()
                }
                // WebTransport: a session after a failed one, and a request after both
                val lookups = AtomicInt(0)
                testClient(Http3Discovery.H3Only, engine = {
                    resolverForTest = { h, p -> if (h == "ep.test" && lookups.incrementAndFetch() == 1) emptyList() else loopback(h, p) }
                    connectTimeout = 3.seconds
                    network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                }).use { c ->
                    assertFailsWith<kotlinx.io.IOException> { c.webTransport("https://server.test:$port/wt") }
                    c.webTransport("https://server.test:$port/wt").close(0, "")
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get("https://server.test:$port/").version)
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * BrokenAltSvc's own condition within one call: a record's QUIC-only endpoint that fails while the request then goes
     * through another way (the origin, here) is marked broken, so the next requests do not wait the connect timeout on it
     * again. Before, no QUIC-only endpoint was ever marked, and `Preferred` paid the whole connect timeout on every request.
     */
    @Test fun negative_aDeadQuicOnlyEndpointIsMarkedWhenTheOriginServes() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                val rec = record(name, "ep.test", "h3", ech = null, noDefaultAlpn = true)
                val modes: List<Pair<Http3Discovery, KuicksilverEngineConfig.() -> Unit>> =
                    listOf(
                        Http3Discovery.Preferred to {},
                        Http3Discovery.Auto to { http3 { hints = setOf(HostPort("server.test", port)) } },
                    )
                for ((mode, more) in modes) {
                    testClient(mode, engine = {
                        // nothing answers QUIC at the endpoint's address
                        resolverForTest =
                            { h, p -> if (h == "ep.test") listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p)) else loopback(h, p) }
                        connectTimeout = 3.seconds
                        more()
                        network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                    }).use { c ->
                        assertEquals("ok", c.get("https://server.test:$port/").bodyAsText(), "$mode")
                        repeat(2) { i ->
                            val m =
                                kotlin.time.TimeSource.Monotonic
                                    .markNow()
                            assertEquals("ok", c.get("https://server.test:$port/").bodyAsText(), "$mode")
                            val took = m.elapsedNow()
                            assertTrue(took < 1500.milliseconds, "$mode request ${i + 2} waited for the dead endpoint again: $took")
                        }
                    }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A mark on an endpoint with no other way to the service (here H3Only to an ECH-reliant origin) orders it last, it
     * does not skip it: the mark of a stall or a race says another path worked, and none exists here.
     */
    @Test fun negative_aMarkedEndpointWithNoOtherPathIsStillTried() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names)
            try {
                val name = "_$port._https.server.test"
                val rec = record(name, "ep.test", "h3", ech = listA.bytes, noDefaultAlpn = true)
                testClient(Http3Discovery.H3Only, engine = {
                    resolverForTest = loopback
                    connectTimeout = 10.seconds
                    network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                }).use { c ->
                    (c.engine as KuicksilverEngine).brokenAltSvc.markBroken("https://server.test:$port", "ep.test:$port")
                    assertEquals("ok", c.get("https://server.test:$port/").bodyAsText())
                }
                assertEquals(listOf<String?>("server.test"), names.all(), "over ECH to the endpoint")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /** A pooled connection to a marked endpoint carries the request: the mark keeps new connections away, not this one. */
    @Test fun negative_aPooledConnectionToAMarkedEndpointIsUsed() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                val rec = record(name, "ep.test", "h3", ech = null, noDefaultAlpn = true)
                testClient(Http3Discovery.Preferred, engine = {
                    resolverForTest = loopback
                    connectTimeout = 10.seconds
                    network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                }).use { c ->
                    val first = c.get("https://server.test:$port/")
                    assertEquals("ok", first.bodyAsText())
                    assertEquals(ProtocolReason.HttpsRecord, first.kuicksilverDiagnostics?.reason)
                    (c.engine as KuicksilverEngine).brokenAltSvc.markBroken("https://server.test:$port", "ep.test:$port")
                    val second = c.get("https://server.test:$port/")
                    assertEquals("ok", second.bodyAsText())
                    assertEquals(
                        ProtocolReason.ExistingConnection,
                        second.kuicksilverDiagnostics?.reason,
                        "${second.kuicksilverDiagnostics}",
                    )
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A TargetName that did not resolve says nothing of HTTP/3 there: the endpoint is not marked, and the next request,
     * once the name resolves, goes to it.
     */
    @Test fun negative_aTargetNameThatDidNotResolveIsNotMarked() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                val rec = record(name, "ep.test", "h3", ech = null, noDefaultAlpn = true)
                val lookups = AtomicInt(0)
                testClient(Http3Discovery.Preferred, engine = {
                    resolverForTest = { h, p -> if (h == "ep.test" && lookups.incrementAndFetch() == 1) emptyList() else loopback(h, p) }
                    connectTimeout = 3.seconds
                    network {
                        httpsRecordWait = 1.seconds // the records are in by then on a busy host too
                        httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() }
                    }
                }).use { c ->
                    val first = c.get("https://server.test:$port/")
                    assertEquals("ok", first.bodyAsText())
                    assertTrue(first.kuicksilverDiagnostics?.reason != ProtocolReason.HttpsRecord, "the origin served the first")
                    val second = c.get("https://server.test:$port/")
                    assertEquals("ok", second.bodyAsText())
                    assertEquals(ProtocolReason.HttpsRecord, second.kuicksilverDiagnostics?.reason, "the endpoint served the second")
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    private fun loopback4(port: Int) = listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), port))

    /**
     * The SVCB-reliant failure (RFC 9848 section 5.1) after the endpoint `gone.test` was tried: the IOException that says
     * so, caused by that endpoint's failure (its name has no addresses), not a failure before any connection.
     */
    private fun assertReliantFailure(
        e: Throwable,
        case: String,
    ) {
        val reliant = "could be reached, and all of them have an ech parameter"
        assertTrue(reliant in e.message.orEmpty(), "$case: ${e.message}")
        // the original, not a copy coroutines' stack-trace recovery made of it (with the original as its cause)
        val thrown = generateSequence(e) { it.cause }.last { reliant in it.message.orEmpty() }
        val cause = assertNotNull(thrown.cause, "$case: no cause")
        assertTrue("gone.test resolved to no address" in cause.message.orEmpty(), "$case: $cause")
    }

    /**
     * The success path of RFC 9848 in the modes that connect at once: `Preferred` and `H3Only` reach an origin through its
     * record's endpoint `alt.test` (another name than the origin's), over HTTP/3, with ECH: the server sees the origin's
     * name as the inner one only, and the endpoint's name is what was resolved.
     */
    @Test fun preferredAndH3OnlyGoThroughAnEchRecordEndpoint() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names)
            try {
                val name = "_$port._https.server.test"
                val rec = record(name, "alt.test", "h3", ech = listA.bytes, noDefaultAlpn = true)
                for (mode in listOf(Http3Discovery.Preferred, Http3Discovery.H3Only)) {
                    val asked = Names()
                    testClient(mode, engine = {
                        resolverForTest = { h, p ->
                            asked.add(h)
                            loopback(h, p)
                        }
                        connectTimeout = 20.seconds
                        network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                    }).use { c ->
                        val r = c.get("https://server.test:$port/")
                        assertEquals("ok", r.bodyAsText(), "$mode")
                        assertEquals(HttpProtocolVersion.HTTP_3_0, r.version, "$mode")
                        assertEquals(ProtocolReason.HttpsRecord, r.kuicksilverDiagnostics?.reason, "$mode")
                    }
                    assertTrue("alt.test" in asked.all(), "$mode: the endpoint was not resolved: ${asked.all()}")
                    assertEquals(listOf<String?>("server.test"), names.all(), "$mode: the inner name only")
                    names.clear()
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A WebTransport session through its origin's record endpoint `alt.test`, with ECH (RFC 9460 section 9.1: TLS and the
     * request name the origin): the server sees `server.test` as the inner name and in `:authority`, and the application's
     * origin field as it was sent, while `alt.test` is what was resolved.
     */
    @Test fun aWebTransportSessionGoesThroughAnEchRecordEndpoint() =
        h3Test {
            val names = Names()
            val seen = kotlin.concurrent.atomics.AtomicReference<Pair<String?, String>?>(null)
            val (server, port) =
                echServer(EchServerKeys(listOf(keyA)), names, webTransport = true, wtSeen = { o, a -> seen.store(o to a) })
            try {
                val name = "_$port._https.server.test"
                val asked = Names()
                testClient(Http3Discovery.Auto, engine = {
                    resolverForTest = { h, p ->
                        asked.add(h)
                        loopback(h, p)
                    }
                    connectTimeout = 20.seconds
                    network {
                        httpsRecords =
                            HttpsRecordsForTest { n ->
                                if (n ==
                                    name
                                ) {
                                    listOf(record(name, "alt.test", "h3", ech = listA.bytes, noDefaultAlpn = true))
                                } else {
                                    emptyList()
                                }
                            }
                    }
                }).use { c ->
                    val origin = "https://server.test:$port"
                    val session =
                        c.webTransport(
                            "https://server.test:$port/wt",
                            headers = io.kuicksilver.http3.Http3Headers(kotlin.collections.listOf("origin" to origin)),
                        )
                    session.close(0, "")
                    assertEquals(origin to "server.test", seen.load())
                }
                assertTrue("alt.test" in asked.all(), "the endpoint was not resolved: ${asked.all()}")
                assertEquals(listOf<String?>("server.test"), names.all(), "the inner name only")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A WebTransport session's records phase, the resolution and every endpoint's connection, has twice the engine's
     * `connectTimeout`, each endpoint at most one. Three endpoints that never answer fail an SVCB-reliant session after
     * about two connect timeouts, the third not tried, with ConnectTimeoutException and the last endpoint's failure as its
     * cause; before round 10 each endpoint got a connect timeout of its own (three here), and round 10's single one gave
     * the next endpoint, and an SVCB-optional session's origin, nothing after one stalled.
     */
    @Test fun negative_aWebTransportRecordsPhaseHasTwiceTheConnectTimeout() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(EchServerKeys(listOf(keyA)), names, webTransport = true)
            try {
                val name = "_$port._https.server.test"
                val records =
                    listOf(
                        record(name, "dead1.test", "h3", ech = listA.bytes, noDefaultAlpn = true),
                        record(name, "dead2.test", "h3", ech = listA.bytes, noDefaultAlpn = true),
                        record(name, "dead3.test", "h3", ech = listA.bytes, noDefaultAlpn = true),
                    )
                testClient(Http3Discovery.Auto, engine = {
                    // nothing answers QUIC at the endpoints' address
                    resolverForTest =
                        { h, p -> if (h.startsWith("dead")) listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), p)) else loopback(h, p) }
                    connectTimeout = 1500.milliseconds
                    network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) records else emptyList() } }
                }).use { c ->
                    val m =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    val e = assertFails { c.webTransport("https://server.test:$port/wt").close(0, "") }
                    val took = m.elapsedNow()
                    assertTrue(took >= 2800.milliseconds, "the setup took $took, less than two connect timeouts")
                    assertTrue(took < 4200.milliseconds, "the setup took $took: the third endpoint was tried")
                    val timeout =
                        generateSequence(
                            e,
                        ) { it.cause }.filterIsInstance<io.ktor.client.network.sockets.ConnectTimeoutException>().firstOrNull()
                    assertNotNull(timeout, "$e")
                    assertNotNull(timeout.cause, "the last endpoint's failure")
                }
                assertTrue(names.all().isEmpty(), "the origin was not tried: ${names.all()}")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A WebTransport session through the HTTPS records is one call to a listener: the resolution's DNS events and the
     * connection events of each endpoint it tries carry the same request. Before, the pool built a request of its own, and
     * a listener saw the session as two calls.
     */
    @Test fun negative_aWebTransportSessionIsOneCallToAListener() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(null, names, webTransport = true)
            // the endpoint's QUIC server offers no h3: its handshake fails at once (no_application_protocol), and the origin
            // serves the session within what the connect timeout has left
            val bad = quicServer("not-h3")
            try {
                val name = "_$port._https.server.test"
                val requests = kotlin.concurrent.atomics.AtomicReference(emptyList<Pair<String, io.ktor.client.request.HttpRequestData>>())

                fun seen(
                    event: String,
                    r: io.ktor.client.request.HttpRequestData,
                ) {
                    while (true) {
                        val l = requests.load()
                        if (requests.compareAndSet(l, l + (event to r))) return
                    }
                }
                val listener =
                    object : KuicksilverEventListener() {
                        override fun dnsStart(
                            request: io.ktor.client.request.HttpRequestData,
                            host: String,
                            ipv6: Boolean?,
                        ) = seen("dnsStart $host", request)

                        override fun connectFailed(
                            request: io.ktor.client.request.HttpRequestData,
                            failure: ConnectFailure,
                        ) = seen("connectFailed", request)
                    }
                val rec =
                    SvcbRecord(
                        1,
                        "bad.test",
                        kotlin.collections.listOf("h3"),
                        true,
                        bad.localAddress.port,
                        emptyList(),
                        emptyList(),
                        300,
                        name,
                        null,
                    )
                testClient(Http3Discovery.Auto, engine = {
                    resolverForTest = loopback
                    connectTimeout = 10.seconds
                    network { httpsRecords = HttpsRecordsForTest { n -> if (n == name) listOf(rec) else emptyList() } }
                    observability { eventListener = listener }
                }).use { c -> c.webTransport("https://server.test:$port/wt").close(0, "") }
                val all = requests.load()
                assertTrue(all.any { it.first == "connectFailed" }, "$all")
                assertTrue(all.any { it.first.startsWith("dnsStart bad.test") }, "$all")
                val first = all.first().second
                assertTrue(all.all { it.second === first }, "one request: ${all.map { it.first }}")
            } finally {
                bad.close()
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9848 sections 5.1 and 5.3 in the modes that connect to the origin at once: `Preferred`, `http3 { hints }` and
     * `H3Only` resolve the origin's HTTPS records before any ClientHello, as `Auto` does, and an SVCB-reliant request
     * (every endpoint has `ech`) never reaches the origin without ECH. Before, these modes asked for no records and sent
     * the origin's name in a ClientHello without ECH.
     */
    @Test fun negative_everyDiscoveryModeResolvesTheRecordsBeforeAClientHello() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(null, names)
            try {
                val name = "_$port._https.server.test"
                val resolver: suspend (String, Int) -> List<TcpAddress> = { h, p -> if (h == "gone.test") emptyList() else loopback(h, p) }
                val modes: List<Triple<String, Http3Discovery, KuicksilverEngineConfig.() -> Unit>> =
                    listOf(
                        Triple("Preferred", Http3Discovery.Preferred, {}),
                        Triple("Preferred, switched off", Http3Discovery.Preferred, { http3 { allowed = { false } } }),
                        Triple("hints", Http3Discovery.Auto, { http3 { hints = setOf(HostPort("server.test", port)) } }),
                        Triple("H3Only", Http3Discovery.H3Only, {}),
                    )
                for ((mode, discovery, more) in modes) {
                    val asked = AtomicInt(0)
                    val source =
                        HttpsRecordsForTest { n ->
                            asked.incrementAndFetch()
                            if (n == name) listOf(record(name, "gone.test", "h3", "http/1.1", ech = listA.bytes)) else emptyList()
                        }
                    testClient(discovery, engine = {
                        resolverForTest = resolver
                        connectTimeout = 20.seconds
                        network { httpsRecords = source }
                        more()
                    }).use { c ->
                        val e = assertFailsWith<kotlinx.io.IOException>(mode) { c.get("https://server.test:$port/") }
                        assertReliantFailure(e, mode)
                    }
                    assertTrue(asked.load() >= 1, "$mode: the records were not asked for")
                }
                assertEquals(emptyList(), names.all(), "a mode reached the origin without ECH")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * RFC 9848 section 5.3 for a WebTransport session: the origin's HTTPS records are resolved before its QUIC ClientHello,
     * and an SVCB-reliant origin is never reached without ECH. Before, the session connected to the origin at once.
     */
    @Test fun negative_aWebTransportSessionResolvesTheRecordsBeforeAClientHello() =
        h3Test {
            val names = Names()
            val (server, port) = echServer(null, names, webTransport = true)
            try {
                val name = "_$port._https.server.test"
                val asked = AtomicInt(0)
                val source =
                    HttpsRecordsForTest { n ->
                        asked.incrementAndFetch()
                        if (n == name) listOf(record(name, "gone.test", "h3", ech = listA.bytes, noDefaultAlpn = true)) else emptyList()
                    }
                testClient(Http3Discovery.Auto, engine = {
                    resolverForTest = { h, p -> if (h == "gone.test") emptyList() else loopback(h, p) }
                    connectTimeout = 20.seconds
                    network { httpsRecords = source }
                }).use { c ->
                    val e = assertFailsWith<kotlinx.io.IOException> { c.webTransport("https://server.test:$port/wt") }
                    assertReliantFailure(e, "WebTransport")
                }
                assertTrue(asked.load() >= 1, "the records were not asked for")
                assertEquals(emptyList(), names.all(), "the session reached the origin without ECH")
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * Routes of HTTPS record endpoints: the QUIC and TCP sides of one record share one (one retry for both), but two records
     * for the same host and port with different `ech` values each offer their own configuration.
     */
    @Test fun echRoutesAreKeyedByTheRecordsEchValue() {
        val listB = listOf(EchTestKeys.B)
        val routes = EchRoutesOfEndpoints()
        val quicA = HttpsEndpoint("svc.test", 443, quic = true, tcp = false, ech = listA.bytes)
        val tcpA = HttpsEndpoint("svc.test", 443, quic = false, tcp = true, ech = listA.bytes.copyOf())
        val tcpB = HttpsEndpoint("svc.test", 443, quic = false, tcp = true, ech = listB.bytes)
        val a = assertNotNull(routes.of(quicA))
        assertTrue(a === routes.of(tcpA), "one record's sides share a route")
        val b = assertNotNull(routes.of(tcpB))
        assertTrue(a !== b, "another ech value for the same target: another route")
        assertEquals(listA, a.offer.list)
        assertEquals(listB, b.offer.list)
        assertNull(routes.of(HttpsEndpoint("svc.test", 443, quic = true, tcp = true)))
        assertNull(routes.of(null))
    }

    /**
     * With a configured list the connections to a record's endpoint take the request's own route for that endpoint: one for
     * its QUIC side, its TCP side and a tunnel to it, whatever `ech` the records have, and another for another endpoint.
     */
    @Test fun negative_aConfiguredListsRoutesAreOnePerEndpoint() {
        val listB = listOf(EchTestKeys.B)
        val dns = KuicksilverEngineConfig().newRequestDns()
        val routes = EchRoutesOfEndpoints(listA)
        val quic = HttpsEndpoint("svc.test", 443, quic = true, tcp = false, ech = listB.bytes)
        val tcp = HttpsEndpoint("SVC.test.", 443, quic = false, tcp = true, ech = null)

        // as the engine: QUIC through the request's resolution, TCP and a tunnel through the endpoint's view of it
        fun quicRoute(e: HttpsEndpoint) = routes.of(e) ?: dns.echRoute("server.test", e.host, e.port) { listA }

        fun tcpRoute(e: HttpsEndpoint) = dns.connectTo(e.host, e.port, routes.of(e)).echRoute("server.test", "server.test", 443) { listA }
        val route = quicRoute(quic)
        assertEquals(listA, route.offer.list)
        assertTrue(route === tcpRoute(tcp), "both sides share the retry")
        assertTrue(route === dns.tunnelTo(tcp.host, tcp.port, routes.of(tcp)).echRoute("server.test", "server.test", 443) { listA })
        assertNotNull(route.rejected(route.offer, TlsException.EchRejected(listB)))
        val other = tcpRoute(HttpsEndpoint("other.test", 443, quic = false, tcp = true, ech = listB.bytes))
        assertEquals(listA, other.offer.list, "the retry configurations stay with the server that sent them")
        assertFalse(other.offer.retry)
        assertEquals(listA, dns.echRoute("server.test", "server.test", 443) { listA }.offer.list, "the origin itself")
    }

    @Test fun echRouteRetriesOnceAndSharesTheRetryBetweenSiblings() {
        val route = EchRoute(listA)
        val first = route.offer
        assertEquals(listA, first.list)
        assertFalse(first.retry)
        val retryConfigs = listOf(EchTestKeys.B)
        val retry = assertNotNull(route.rejected(first, TlsException.EchRejected(retryConfigs)))
        assertEquals(retryConfigs, retry.list)
        assertTrue(retry.retry)
        // the other side of a race, rejected with the first offer as well: it takes the retry already set, no new one
        val sibling = assertNotNull(route.rejected(first, TlsException.EchRejected(null)))
        assertEquals(retryConfigs, sibling.list)
        // a rejected retry is not retried (RFC 9849 section 6.1.6)
        assertNull(route.rejected(retry, TlsException.EchRejected(retryConfigs)))
        // securely disabled: no usable retry configurations, the retry offers none
        val disabled = assertNotNull(EchRoute(listA).let { it.rejected(it.offer, TlsException.EchRejected(null)) })
        assertNull(disabled.list)
        // rv-plat13 m-2: a retry securely disabled (no retry configurations) still gets its retry with ECH off
        val offRetry = assertNotNull(route.rejected(retry, TlsException.EchRejected(null)))
        assertNull(offRetry.list)
        assertTrue(offRetry.retry)
        // ECH off: nothing more to retry
        assertNull(route.rejected(offRetry, TlsException.EchRejected(retryConfigs)))
        assertNull(route.rejected(offRetry, TlsException.EchRejected(null)))
    }

    /**
     * A retry that was securely disabled goes on with ECH off, whatever its siblings set meanwhile: three connections for
     * one, never a further offer of a configuration.
     */
    @Test fun negative_aRetrySecurelyDisabledTakesNoSiblingsConfigurations() {
        val b = listOf(EchTestKeys.B)
        val both =
            (listA.bytes.drop(2) + b.bytes.drop(2)).toByteArray().let {
                EchConfigList.parse(byteArrayOf((it.size shr 8).toByte(), it.size.toByte()) + it)
            }
        val route = EchRoute(listA)
        val first = route.offer
        val one = assertNotNull(route.rejected(first, TlsException.EchRejected(b)))
        val two = assertNotNull(route.rejected(first, TlsException.EchRejected(b)))
        assertNull(assertNotNull(route.rejected(one, TlsException.EchRejected(null))).list)
        // the third connection of the first offer brings other configurations: its own retry
        val three = assertNotNull(route.rejected(first, TlsException.EchRejected(both)))
        assertEquals(both, three.list)
        val off = assertNotNull(route.rejected(two, TlsException.EchRejected(null)))
        assertNull(off.list)
        assertNull(route.rejected(off, TlsException.EchRejected(null)), "nothing follows ECH off")
        assertEquals(both, route.offer.list, "the third connection's offer is still the route's")
        assertNull(assertNotNull(route.rejected(three, TlsException.EchRejected(null))).list)
    }

    /**
     * A rejection's own answer decides (RFC 9849 section 6.1.6): a connection rejected with retry configurations is retried
     * with them, also after a sibling was securely disabled; not with those a retry was already securely disabled under.
     */
    @Test fun negative_retryConfigurationsAreUsedAfterASiblingWasDisabled() {
        val b = listOf(EchTestKeys.B)
        val route = EchRoute(listA)
        val first = route.offer
        assertNull(assertNotNull(route.rejected(first, TlsException.EchRejected(null))).list)
        val retry = assertNotNull(route.rejected(first, TlsException.EchRejected(b)))
        assertEquals(b, retry.list)
        assertTrue(retry.retry)
        assertTrue(route.offer === retry, "the next connection of the request has it too")
        // a third first offer, rejected without: a sibling's configurations are preferred to ECH off
        assertTrue(route.rejected(first, TlsException.EchRejected(null)) === retry)
        // it stays the last offer of a configuration, whoever is rejected afterwards
        assertNull(route.rejected(retry, TlsException.EchRejected(b)))
        val off = assertNotNull(route.rejected(retry, TlsException.EchRejected(null)))
        assertNull(off.list)
        assertNull(assertNotNull(route.rejected(first, TlsException.EchRejected(b))).list, "the same configurations were disabled")
        assertNull(route.rejected(off, TlsException.EchRejected(b)))
    }

    /** The same for an early request, which learns of its connection's rejection itself. */
    @Test fun negative_anEarlyRequestsRetryConfigurationsAreUsedAfterASiblingWasDisabled() {
        val b = listOf(EchTestKeys.B)
        val route = EchRoute(listA)
        val first = route.offer
        assertNotNull(route.rejected(first, TlsException.EchRejected(null)))
        val retry = assertNotNull(route.earlyRejected(offeredRetry = false, TlsException.EchRejected(b)))
        assertEquals(b, retry.list)
        // rejected without configurations as the sibling was: ECH off, as before
        val off = EchRoute(listA)
        assertNotNull(off.rejected(off.offer, TlsException.EchRejected(null)))
        assertNull(assertNotNull(off.earlyRejected(offeredRetry = false, TlsException.EchRejected(null))).list)
    }

    /** The connections of a request whose sibling is securely disabled while they are set up: bounded, and with ECH. */
    @Test fun negative_aSetupRejectedAfterASiblingWasDisabledIsRetriedWithItsConfigurations() =
        clientTest {
            val b = listOf(EchTestKeys.B)
            val route = EchRoute(listA)
            val offers = ArrayList<EchConfigList?>()
            val r =
                withEchRetry(route) { offer ->
                    offers += offer.list
                    if (offers.size == 1) {
                        assertNotNull(route.rejected(offer, TlsException.EchRejected(null))) // the sibling
                        throw TlsException.EchRejected(b)
                    }
                    "connected"
                }
            assertEquals("connected", r)
            assertEquals(kotlin.collections.listOf<EchConfigList?>(listA, b), offers)
            // every setup rejected without end: three connections, the last with ECH off
            offers.clear()
            assertFailsWith<TlsException.EchRejected> {
                withEchRetry(EchRoute(listA)) { offer ->
                    offers += offer.list
                    throw TlsException.EchRejected(b.takeIf { offers.size == 1 })
                }
            }
            assertEquals(kotlin.collections.listOf<EchConfigList?>(listA, b, null), offers)
        }

    /**
     * The hop to an `https://` proxy has its own ClientHello: it never offers the origins' configurations of the `tls` block,
     * not even one for the proxy's own name, and it sends GREASE as [EchClientConfig.grease] says.
     */
    @Test fun negative_proxyHopOffersNoEchConfiguration() {
        for (g in kotlin.collections.listOf(true, false)) {
            val config =
                KuicksilverEngineConfig().apply {
                    tls {
                        versions = TlsVersions.Tls13
                        ech {
                            configLists = mapOf("proxy.internal" to listA)
                            grease = g
                        }
                    }
                }
            val built = config.proxyTlsConfigFor("proxy.internal")
            assertNull(built.echConfigList, "the tls block's ECH configuration went to the proxy")
            assertEquals(g, built.echGrease, "GREASE on the proxy hop follows ech.grease")
        }
    }

    /** A rejection on the proxy hop is the proxy's: it never makes the origin's connection retry with its configurations. */
    @Test fun negative_aProxyHopRejectionIsNotTheOrigins() {
        val proxy = ProxyTlsException("TLS to the proxy failed", TlsException.EchRejected(listOf(EchTestKeys.B)))
        assertNull(echRejectionIn(proxy))
        assertNull(echRejectionIn(RuntimeException("wrapped", proxy)))
        assertNotNull(echRejectionIn(RuntimeException("wrapped", TlsException.EchRejected(null))))
    }

    /**
     * A 0-RTT request on a connection whose ECH was rejected is sent once more, on a connection with the retry's offer; never
     * when that connection already was the retry (RFC 9849 section 6.1.6: one retry), which would make a third connection.
     */
    @Test fun negative_anEarlyRequestOnARejectedRetryIsNotSentAThirdTime() {
        fun resends(
            alreadyResent: Boolean = false,
            handshakeComplete: Boolean = false,
            offeredRetry: Boolean = false,
            echOffResent: Boolean = false,
        ) = resendsAfterEarlyEchRejection(alreadyResent, handshakeComplete, offeredRetry, echOffResent)
        assertTrue(resends())
        assertFalse(resends(alreadyResent = true))
        assertFalse(resends(handshakeComplete = true))
        // a connection that offered a retry's configuration: once more with ECH off at most (the route says whether)
        assertTrue(resends(offeredRetry = true))
        assertTrue(resends(offeredRetry = true, alreadyResent = true))
        assertFalse(resends(offeredRetry = true, echOffResent = true))
        assertFalse(resends(offeredRetry = true, handshakeComplete = true))
        // the route's answer for the connection that offered the retry: a third offer of the same configuration never
        val route = EchRoute(listA)
        val retry = assertNotNull(route.earlyRejected(offeredRetry = false, TlsException.EchRejected(listOf(EchTestKeys.B))))
        assertEquals(listOf(EchTestKeys.B), retry.list)
        assertNull(route.earlyRejected(offeredRetry = true, TlsException.EchRejected(listOf(EchTestKeys.B))))
    }

    /**
     * Blind spot of rv-plat13 m-2: a 0-RTT connection that offered the retry's configuration and whose rejection securely
     * disabled ECH (no retry configurations) sends the early request once more with ECH off (RFC 9849 section 6.1.6, SHOULD),
     * also when the connection's own end already moved the route to ECH off; the first rejection of an early connection
     * goes on with the retry's offer, set there or by a sibling.
     */
    @Test fun negative_anEarlyRetrySecurelyDisabledGoesOnceMoreWithEchOff() {
        val b = listOf(EchTestKeys.B)
        // the request's own answer to the retry's rejection
        val route = EchRoute(listA)
        assertNotNull(route.rejected(route.offer, TlsException.EchRejected(b)))
        val off = assertNotNull(route.earlyRejected(offeredRetry = true, TlsException.EchRejected(null)))
        assertNull(off.list)
        assertTrue(off.retry)
        // the connection's end took the rejection first (noteLateEchRejection): the request finds ECH off and takes it
        val handled = EchRoute(listA)
        val r = assertNotNull(handled.rejected(handled.offer, TlsException.EchRejected(b)))
        assertNotNull(handled.rejected(r, TlsException.EchRejected(null)))
        val taken = assertNotNull(handled.earlyRejected(offeredRetry = true, TlsException.EchRejected(null)))
        assertNull(taken.list)
        // ECH off and rejected again cannot happen (nothing offered), and nothing follows it either
        assertNull(EchRoute(null).earlyRejected(offeredRetry = true, TlsException.EchRejected(null)))
        // a first rejection whose retry a sibling set already: the request goes on with it
        val sib = EchRoute(listA)
        val set = assertNotNull(sib.rejected(sib.offer, TlsException.EchRejected(b)))
        assertTrue(sib.earlyRejected(offeredRetry = false, TlsException.EchRejected(b)) === set)
    }

    // ---- wire helpers ----

    /** A ClientHello's server_name (host_name) and extension types, read from its first TLS record. */
    private class ClientHelloView(
        val serverName: String?,
        val extensions: List<Int>,
        /** The versions of `supported_versions` (RFC 9846 section 4.3.1) in order, GREASE values left out; empty without it. */
        val supportedVersions: List<Int>,
    ) {
        companion object {
            fun parse(record: ByteArray): ClientHelloView {
                var p = 5 + 4 + 2 + 32 // record header, handshake header, legacy_version, random

                fun u8() = record[p++].toInt() and 0xff

                fun u16() = (u8() shl 8) or u8()
                // each length read first: `p += u8()` would add to the p before the read
                val sessionId = u8()
                p += sessionId
                val suites = u16()
                p += suites
                val compression = u8()
                p += compression
                val extensions = u16()
                val end = p + extensions
                val types = ArrayList<Int>()
                val versions = ArrayList<Int>()
                var sni: String? = null
                while (p + 4 <= end) {
                    val type = u16()
                    val len = u16()
                    if (type == 0) {
                        // server_name_list length (2), name_type (1), HostName length (2)
                        val n = ((record[p + 3].toInt() and 0xff) shl 8) or (record[p + 4].toInt() and 0xff)
                        sni = record.copyOfRange(p + 5, p + 5 + n).decodeToString()
                    }
                    if (type == 0x2b) {
                        for (i in 0 until (record[p].toInt() and 0xff) / 2) {
                            val v = ((record[p + 1 + 2 * i].toInt() and 0xff) shl 8) or (record[p + 2 + 2 * i].toInt() and 0xff)
                            if (v and 0x0f0f != 0x0a0a) versions += v
                        }
                    }
                    types += type
                    p += len
                }
                return ClientHelloView(sni, types, versions)
            }
        }
    }

    /**
     * A TCP relay on 127.0.0.1 to [originPort] that hands the first TLS record of every connection (the ClientHello) to
     * [block]'s channel before forwarding it.
     */
    private suspend fun helloRelay(
        originPort: Int,
        block: suspend (Int, Channel<ByteArray>) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        val hellos = Channel<ByteArray>(Channel.UNLIMITED)
        try {
            coroutineScope {
                val relay =
                    launch {
                        while (true) {
                            val s = listener.accept()
                            launch {
                                s.use {
                                    val input = s.openReadChannel()
                                    val output = s.openWriteChannel(autoFlush = true)
                                    connectTcp(selector, InetSocketAddress("127.0.0.1", originPort)).use { o ->
                                        val oIn = o.openReadChannel()
                                        val oOut = o.openWriteChannel(autoFlush = true)
                                        val first = readRecord(input)
                                        hellos.send(first)
                                        oOut.writeByteArray(first)
                                        coroutineScope {
                                            launch { runCatching { input.copyAndClose(oOut) } }
                                            runCatching { oIn.copyAndClose(output) }
                                        }
                                    }
                                }
                            }.invokeOnCompletion { s.close() } // also one cancelled before it began
                        }
                    }
                block((listener.localAddress as InetSocketAddress).port, hellos)
                relay.cancel()
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    /** An HTTP CONNECT proxy to 127.0.0.1:[originPort] that reports the CONNECT line and the first TLS record in the tunnel. */
    private suspend fun capturingTunnel(
        originPort: Int,
        block: suspend (Int, () -> String?, Channel<ByteArray>) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        val hello = Channel<ByteArray>(Channel.UNLIMITED)
        var line: String? = null
        try {
            coroutineScope {
                val proxy =
                    launch {
                        listener.accept().use { s ->
                            val input = s.openReadChannel()
                            val output = s.openWriteChannel(autoFlush = true)
                            line = input.readLine(LineEnding.Lenient)
                            while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) {}
                            connectTcp(selector, InetSocketAddress("127.0.0.1", originPort)).use { o ->
                                output.writeStringUtf8("HTTP/1.1 200 Connection established\r\n\r\n")
                                val oIn = o.openReadChannel()
                                val oOut = o.openWriteChannel(autoFlush = true)
                                val first = readRecord(input)
                                hello.send(first)
                                oOut.writeByteArray(first)
                                coroutineScope {
                                    launch { runCatching { input.copyAndClose(oOut) } }
                                    runCatching { oIn.copyAndClose(output) }
                                }
                            }
                        }
                    }
                block((listener.localAddress as InetSocketAddress).port, { line }, hello)
                proxy.cancel()
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    private suspend fun readRecord(input: ByteReadChannel): ByteArray {
        val head = input.readByteArray(5)
        val len = ((head[3].toInt() and 0xff) shl 8) or (head[4].toInt() and 0xff)
        return head + input.readByteArray(len)
    }

    private companion object {
        /** encrypted_client_hello (RFC 9849 section 11.1). */
        const val ECH_EXTENSION = 0xfe0d
    }
}
