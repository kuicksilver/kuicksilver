// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    io.kuicksilver.annotations.DelicateKuicksilverApi::class,
)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.copyAndClose
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.server.H2cMode
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.KslTestHooks
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9325 section 4.4 on the way through an `https://` proxy: everything the connection carries is protected by the keys of
 * the session with the proxy, a tunnel's own TLS included, so a TLS 1.2 session with the proxy that nears its record limit
 * winds the connection down as the origin's own does ([ClientRecordLimitTest]). The limit of every TLS 1.2 session is
 * lowered to [RECORDS] through the native test hooks; an origin on TLS 1.3 has no such limit, so there only the proxy's
 * session can tell.
 */
class ClientProxyRecordLimitTest {
    @BeforeTest fun lowerTheLimit() {
        KslLoader.ensureLoaded()
        KslTestHooks.require()
        TlsConnection.handshakeCompletedForTest = { c ->
            // TlsConnection.protocolVersion is not set yet: the wire version's second octet, 0x0303 for TLS 1.2
            c.withSslForTest { if (Ksl.sslGet(it, KslConst.GET_VERSION)[1].toInt() == 0x03) KslTestHooks.setRecordLimit(it, RECORDS) }
        }
    }

    @AfterTest fun restore() {
        TlsConnection.handshakeCompletedForTest = null
    }

    private val echoes: Application.() -> Unit = { routing { post("/") { call.respondText("ok " + call.receiveText()) } } }

    /** Runs [block] with the port of an origin that echoes a POST: cleartext (HTTP/1.1 and h2c), or TLS 1.3 when [secure]. */
    private suspend fun <T> origin(
        secure: Boolean,
        block: suspend (Int) -> T,
    ): T {
        val (server, port) =
            if (secure) {
                testServer(configure = { http2 { enabled = true } }, module = echoes)
            } else {
                testServer(plain = true, configure = {
                    connectors.clear()
                    plainConnector {
                        host = "127.0.0.1"
                        port = 0
                        h2c = H2cMode.WithHttp11
                        allowMisdirectedHosts = true
                    }
                }, module = echoes)
            }
        try {
            return block(port)
        } finally {
            server.stopSuspend(0, 0)
        }
    }

    /** A cleartext proxy that answers each CONNECT with a tunnel to [originPort]; TLS 1.2 is put in front of it. */
    private suspend fun <T> connectProxy(
        originPort: Int,
        block: suspend (Int) -> T,
    ): T {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        try {
            return coroutineScope {
                val accepting =
                    launch {
                        while (true) {
                            val s = listener.accept()
                            launch {
                                s.use {
                                    val input = s.openReadChannel()
                                    val output = s.openWriteChannel(autoFlush = true)
                                    while (!input.readLine(LineEnding.Lenient).isNullOrEmpty()) continue
                                    output.writeStringUtf8(CONNECT_OK)
                                    connectTcp(selector, InetSocketAddress("127.0.0.1", originPort)).use { o ->
                                        val oIn = o.openReadChannel()
                                        val oOut = o.openWriteChannel(autoFlush = true)
                                        coroutineScope {
                                            launch { runCatching { input.copyAndClose(oOut) } }
                                            runCatching { oIn.copyAndClose(output) }
                                        }
                                    }
                                }
                            }.invokeOnCompletion { s.close() } // also one cancelled before it began
                        }
                    }
                try {
                    block((listener.localAddress as InetSocketAddress).port)
                } finally {
                    accepting.cancelAndJoin()
                }
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    /**
     * Runs [block] with a client whose proxy speaks TLS 1.2 and passes the plaintext to [behindPort] (an origin for the
     * absolute form, a [connectProxy] for a tunnel); answers how many connections to the proxy were made.
     */
    private suspend fun connectionsThroughTheProxy(
        behindPort: Int,
        engine: KuicksilverEngineConfig.() -> Unit = {},
        block: suspend (HttpClient) -> Unit,
    ): Int =
        Tls12KslServer.with(behindPort, alpn = listOf("http/1.1")) { proxy ->
            testClient(engine = {
                network { dns = Dns { listOf(IpAddress.parse("127.0.0.1")) } }
                connectTimeout = 20.seconds
                tls { trust = TrustConfig.AnchoredCa(listOf(ClientFixtures.testCa, Certificate(RsaTestCert.root))) }
                proxies { resolver = ProxyResolver { ResolvedProxy.https("server.test", proxy.port) } }
                engine()
            }).use { block(it) }
            generateSequence { proxy.outcomes.tryReceive().getOrNull() }.count { it.failure == null }
        }

    private suspend fun HttpClient.echo(
        url: String,
        text: String,
        version: HttpProtocolVersion,
    ) {
        val r = post(url) { setBody(text) }
        assertEquals(version, r.version)
        assertEquals("ok $text", r.bodyAsText())
    }

    private suspend fun HttpClient.echoAll(
        url: String,
        version: HttpProtocolVersion,
    ) {
        for (i in 1..REQUESTS) echo(url, "$i", version)
    }

    private fun assertMoved(made: Int) = assertTrue(made in 2..REQUESTS / 10, "$made connections")

    /** An `http://` origin (RFC 9112 section 3.2.2): the session with the proxy is the connection's only one. */
    @Test fun absoluteFormRequestsMoveToANewConnectionBeforeTheLimit() =
        clientTest {
            origin(secure = false) { port ->
                assertMoved(connectionsThroughTheProxy(port) { it.echoAll("http://server.test:$port/", HttpProtocolVersion.HTTP_1_1) })
            }
        }

    @Test fun http11RequestsInATunnelMoveToANewConnectionBeforeTheLimit() =
        clientTest {
            origin(secure = true) { port ->
                connectProxy(port) { proxy ->
                    assertMoved(
                        connectionsThroughTheProxy(proxy, { http2 { enabled = false } }) {
                            it.echoAll("https://server.test:$port/", HttpProtocolVersion.HTTP_1_1)
                        },
                    )
                }
            }
        }

    @Test fun http2RequestsInATunnelMoveToANewConnectionBeforeTheLimit() =
        clientTest {
            origin(secure = true) { port ->
                connectProxy(port) { proxy ->
                    assertMoved(
                        connectionsThroughTheProxy(proxy) { it.echoAll("https://server.test:$port/", HttpProtocolVersion.HTTP_2_0) },
                    )
                }
            }
        }

    @Test fun h2cRequestsInATunnelMoveToANewConnectionBeforeTheLimit() =
        clientTest {
            origin(secure = false) { port ->
                connectProxy(port) { proxy ->
                    assertMoved(
                        connectionsThroughTheProxy(proxy, { http2 { priorKnowledge = setOf(HostPort("server.test", port)) } }) {
                            it.echoAll("http://server.test:$port/", HttpProtocolVersion.HTTP_2_0)
                        },
                    )
                }
            }
        }

    /** TLS 1.2 with the origin too: both sessions near their limits, and either tells. */
    @Test fun bothSessionsNearTheirLimits() =
        clientTest {
            origin(secure = false) { port ->
                for ((alpn, version) in listOf("h2" to HttpProtocolVersion.HTTP_2_0, "http/1.1" to HttpProtocolVersion.HTTP_1_1)) {
                    Tls12KslServer.with(port, alpn = listOf(alpn)) { tls12 ->
                        connectProxy(tls12.port) { proxy ->
                            assertMoved(connectionsThroughTheProxy(proxy) { it.echoAll("https://server.test:${tls12.port}/", version) })
                        }
                    }
                }
            }
        }

    /** The request in flight as the tunnel's connection winds down ends on it, its body still being sent. */
    @Test fun anHttp2RequestInFlightInATunnelEndsOnItsConnection() =
        clientTest {
            val finish = CompletableDeferred<Unit>()
            val started = CompletableDeferred<Unit>()
            val slow =
                object : OutgoingContent.WriteChannelContent() {
                    override suspend fun writeTo(channel: ByteWriteChannel) {
                        channel.writeStringUtf8("first,")
                        channel.flush()
                        started.complete(Unit)
                        finish.await()
                        channel.writeStringUtf8("last")
                    }
                }
            origin(secure = true) { port ->
                val url = "https://server.test:$port/"
                connectProxy(port) { proxy ->
                    assertMoved(
                        connectionsThroughTheProxy(proxy) { c ->
                            coroutineScope {
                                val inFlight = async { c.post(url) { setBody(slow) }.bodyAsText() }
                                withTimeout(20.seconds) { started.await() }
                                c.echoAll(url, HttpProtocolVersion.HTTP_2_0)
                                finish.complete(Unit)
                                assertEquals("ok first,last", withTimeout(20.seconds) { inFlight.await() })
                            }
                        },
                    )
                }
            }
        }

    private companion object {
        const val RECORDS = 160L
        const val REQUESTS = 300
    }
}
