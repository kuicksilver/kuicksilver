// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.http.cio.ParserException
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.copyAndClose
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.io.readByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** HTTPS through an HTTP proxy: a CONNECT tunnel (RFC 9110 section 9.3.6) to the TLS origin. */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
class ClientProxyTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Proxy-Authorization is for the proxy that asked for it (RFC 9110 section 11.7.2): it goes on the CONNECT, never inside
     * the tunnel to the origin; nor does Proxy-Connection.
     */
    @Test fun negative_proxyCredentialsStayOnTheConnect() =
        clientTest {
            val (server, port) =
                testServer {
                    routing {
                        get("/") {
                            val h = call.request.headers
                            call.respondText("${h[HttpHeaders.ProxyAuthorization]}|${h["Proxy-Connection"]}")
                        }
                    }
                }
            try {
                tunnelProxy(port) { proxyPort, connectHead ->
                    testClient(engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) }).use { c ->
                        val body =
                            c
                                .get("https://127.0.0.1:$port/") {
                                    header(HttpHeaders.ProxyAuthorization, "Basic cHJveHk6c2VjcmV0")
                                    header("Proxy-Connection", "keep-alive")
                                }.bodyAsText()
                        assertEquals("null|null", body, "the origin received proxy fields through the tunnel")
                        assertEquals(true, connectHead().any { it == "Proxy-Authorization: Basic cHJveHk6c2VjcmV0" })
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * An IPv6 zone is this host's own (RFC 4007 section 6): a proxy would take the address on its own link, another node,
     * so a zoned literal goes through no proxy (HTTP CONNECT, absolute-form or SOCKS5), as CONNECT-UDP already refuses it
     * (RFC 9298 section 3); nothing reaches the proxy. Before, the zone was stripped and the address forwarded.
     */
    @Test fun negative_aZonedAddressGoesThroughNoProxy() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("through") } } }
            try {
                for (scheme in listOf("https", "http")) {
                    tunnelProxy(port) { proxyPort, connectHead ->
                        testClient(engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) }).use { c ->
                            val e = assertFailsWith<Throwable> { c.get("$scheme://[fe80::1%25en0]:$port/x") }
                            assertTrue("zone" in e.message.orEmpty(), "$scheme: $e")
                            assertEquals(emptyList(), connectHead(), "$scheme: the proxy was asked")
                        }
                    }
                }
                // nothing listens on the SOCKS port: the refusal comes before any connection
                testClient(engine = { proxy = ProxyBuilder.socks("127.0.0.1", 9) }).use { c ->
                    val e = assertFailsWith<Throwable> { c.get("http://[fe80::1%25en0]:$port/x") }
                    assertTrue("zone" in e.message.orEmpty(), "socks: $e")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The CONNECT carries no Proxy-Connection: RFC 9112 appendix C.2.2, "clients are encouraged not to send the
     * Proxy-Connection header field in any requests".
     */
    @Test fun negative_connectCarriesNoProxyConnection() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("through") } } }
            try {
                tunnelProxy(port) { proxyPort, connectHead ->
                    testClient(engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) }).use { c ->
                        assertEquals("through", c.get("https://127.0.0.1:$port/").bodyAsText())
                        val head = connectHead()
                        assertTrue(head.first().startsWith("CONNECT "), "$head")
                        assertEquals(
                            emptyList(),
                            head.filter { it.startsWith("Proxy-Connection:", ignoreCase = true) },
                            "the CONNECT sent Proxy-Connection",
                        )
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A client MUST ignore Content-Length and Transfer-Encoding in a 2xx response to CONNECT (RFC 9110 section 9.3.6): the
     * bytes after the head are the tunnel's. A proxy that sends `Content-Length: 5` must not make the client wait for five
     * bytes before its ClientHello.
     */
    @Test fun contentLengthOnConnectResponseIsIgnored() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("through") } } }
            try {
                tunnelProxy(port, connectResponse = "HTTP/1.1 200 Connection established\r\nContent-Length: 5\r\n\r\n") { proxyPort, _ ->
                    testClient(engine = {
                        proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort"))
                        connectTimeout = 5.seconds
                    }).use { c ->
                        assertEquals("through", c.get("https://127.0.0.1:$port/").bodyAsText())
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A client MUST be able to parse 1xx responses before the final one (RFC 9110 section 15.2), the CONNECT's included:
     * a 100 and a 103 from the proxy are skipped and its 200 opens the tunnel. Before, the first 1xx failed the tunnel
     * with a ProxyException.
     */
    @Test fun interimResponsesBeforeTheConnectAnswerAreSkipped() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("through") } } }
            try {
                val interim = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
                tunnelProxy(port, connectResponse = interim + "HTTP/1.1 200 Connection established\r\n\r\n") { proxyPort, _ ->
                    testClient(engine = {
                        proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort"))
                        connectTimeout = 5.seconds
                    }).use { c ->
                        assertEquals("through", c.get("https://127.0.0.1:$port/").bodyAsText())
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A client MUST wait for a 2xx to its CONNECT before it sends tunnel data, or say `Connection: close` (RFC 9931 section
     * 8); this one waits. A proxy that refuses the CONNECT with 407 receives nothing after the CONNECT head, neither a TLS
     * ClientHello (https) nor a WebSocket handshake (ws://), up to the client's close: early bytes would land before it
     * whenever they were sent, so no time window is needed.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_noTunnelByteBeforeTheConnectAnswer() =
        clientTest {
            val selector = SelectorManager(Dispatchers.IO)
            val listener = bindTcp(selector, "127.0.0.1", 0)
            try {
                coroutineScope {
                    // per connection: the CONNECT line and the bytes that followed its head until the client closed
                    val seen =
                        async {
                            List(2) {
                                listener.accept().use { s ->
                                    val input = s.openReadChannel()
                                    val output = s.openWriteChannel(autoFlush = true)
                                    val line = input.readLine(LineEnding.Lenient).orEmpty()
                                    while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
                                    output.writeStringUtf8("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                                    val after = withTimeout(10.seconds) { runCatching { input.readBuffer().readByteArray() } }
                                    line to after.getOrElse { ByteArray(0) }.size
                                }
                            }
                        }
                    val proxyPort = (listener.localAddress as InetSocketAddress).port
                    testClient(engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) }, block = { install(WebSockets) })
                        .use { c ->
                            assertEquals(407, assertFailsWith<ProxyException> { c.get("https://127.0.0.1:1/").bodyAsText() }.replyCode)
                            assertEquals(407, assertFailsWith<ProxyException> { c.webSocket("ws://127.0.0.1:2/ws") {} }.replyCode)
                        }
                    assertEquals(
                        listOf("CONNECT 127.0.0.1:1 HTTP/1.1" to 0, "CONNECT 127.0.0.1:2 HTTP/1.1" to 0),
                        seen.await(),
                        "bytes after the CONNECT head before its answer",
                    )
                }
            } finally {
                listener.close()
                selector.close()
            }
        }

    /**
     * HTTP/3 cannot go through the proxy (no UDP over HTTP CONNECT or SOCKS5), so `H3Only` with a proxy fails the request
     * without contacting the proxy. Before, the request silently went over HTTP/1.1 through the proxy, the opposite of
     * what `H3Only` promises (failures are reported, never retried over TCP).
     */
    @Test fun negative_h3OnlyWithAProxyFails() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("through") } } }
            try {
                tunnelProxy(port) { proxyPort, connectHead ->
                    testClient(Http3Discovery.H3Only, engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) })
                        .use { c ->
                            val e = assertFailsWith<UnsupportedOperationException> { c.get("https://127.0.0.1:$port/").bodyAsText() }
                            assertTrue(e.message!!.contains("HTTP/3") && e.message!!.contains("proxy"), e.message)
                            assertEquals(emptyList<String>(), connectHead(), "the proxy was contacted")
                        }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A proxy that answers the CONNECT with a 4 MiB head: the client stops reading at 64 KiB, fails the request with a
     * ParserException naming the limit and closes the connection. Before, the CONNECT response head had no size limit.
     */
    @Test fun negative_hugeConnectResponseHeadFails() =
        clientTest {
            val selector = SelectorManager(Dispatchers.IO)
            val listener = bindTcp(selector, "127.0.0.1", 0)
            try {
                coroutineScope {
                    val proxyClosedBy =
                        async {
                            listener.accept().use { s ->
                                val input = s.openReadChannel()
                                val output = s.openWriteChannel(autoFlush = false)
                                while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
                                runCatching {
                                    output.writeStringUtf8("HTTP/1.1 200 Connection established\r\n")
                                    repeat(1024) { output.writeStringUtf8("X-Pad: " + "p".repeat(4000) + "\r\n") }
                                    output.writeStringUtf8("\r\n")
                                    output.flush()
                                }
                                // the client closes its side once it gives up on the head; with the rest of the head
                                // unread there, the close may arrive as a reset
                                withTimeout(10.seconds) {
                                    try {
                                        input.awaitContent()
                                    } catch (_: kotlinx.io.IOException) {
                                        false
                                    }
                                }
                            }
                        }
                    val proxyPort = (listener.localAddress as InetSocketAddress).port
                    testClient(engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) }).use { c ->
                        val e = assertFailsWith<ParserException> { c.get("https://127.0.0.1:1/").bodyAsText() }
                        assertTrue(e.message!!.contains("65536"), e.message)
                    }
                    assertEquals(false, proxyClosedBy.await(), "the client kept the proxy connection open")
                }
            } finally {
                listener.close()
                selector.close()
            }
        }

    /** `Auto` with a proxy keeps using HTTP/1.1 through it (HTTP/3 is not attempted, Alt-Svc is not used). */
    @Test fun autoWithAProxyUsesHttp11ThroughIt() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("through") } } }
            try {
                tunnelProxy(port) { proxyPort, _ ->
                    testClient(Http3Discovery.Auto, engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) })
                        .use { c ->
                            val r = c.get("https://127.0.0.1:$port/")
                            assertEquals("through", r.bodyAsText())
                            assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                        }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A host with a character no host name has (RFC 3986 section 3.2.2) goes to no proxy, in no form: a CONNECT and an
     * absolute-form request, to an HTTP or an `https://` proxy, and a SOCKS5 domain name fail before the proxy is connected to.
     */
    @Test fun negative_aHostWithACharacterNoHostNameHasReachesNoProxy() =
        clientTest {
            coroutineScope {
                val selector = SelectorManager(Dispatchers.IO)
                val listener = bindTcp(selector, "127.0.0.1", 0)
                val accepted = ArrayList<String>()
                var now = ""
                val acceptor =
                    launch {
                        while (true) {
                            listener.accept().close()
                            accepted += now
                        }
                    }
                try {
                    val port = (listener.localAddress as InetSocketAddress).port
                    val proxies =
                        listOf(
                            ResolvedProxy.http("127.0.0.1", port),
                            ResolvedProxy.https("127.0.0.1", port),
                            ResolvedProxy.socks5("127.0.0.1", port, remoteDns = true),
                        )
                    for (via in proxies) {
                        testClient(engine = { proxies { resolver = ProxyResolver { via } } }).use { c ->
                            for (scheme in listOf(URLProtocol.HTTP, URLProtocol.HTTPS)) {
                                for (ch in "\r\n\u0000 \u007f@/?#\\") {
                                    now = "${scheme.name} U+${ch.code.toString(16)} via $via"
                                    val e =
                                        assertFailsWith<kotlinx.io.IOException>(now) {
                                            c.get {
                                                url {
                                                    protocol = scheme
                                                    host = "a.test${ch}b.test"
                                                }
                                            }
                                        }
                                    assertTrue("which no host name has" in e.message.orEmpty(), "$now: $e")
                                }
                            }
                        }
                    }
                } finally {
                    acceptor.cancel()
                    listener.close()
                    selector.close()
                }
                assertEquals(emptyList(), accepted, "a proxy was asked")
            }
        }

    /**
     * A numeric host that platforms read differently (octal or hex parts, a value past 32 bits) or an IPv6 text that is no
     * literal goes nowhere through a proxy either: the call fails as it does directly, before any proxy is asked, so the
     * proxy never reads it its own way past rules (`no_proxy`) that never saw an address. Before, an https request through
     * a CONNECT proxy sent it on unchanged.
     */
    @Test fun negative_aHostPlatformsReadDifferentlyIsNotSentThroughAConnectProxy() =
        clientTest {
            tunnelProxy(1) { proxyPort, connectHead ->
                testClient(engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) }).use { c ->
                    for (host in listOf("0x7f.1", "010.0.0.1", "4294967296")) {
                        val e = kotlin.test.assertFailsWith<kotlinx.io.IOException>(host) { c.get("https://$host/") }
                        assertTrue("every platform reads alike" in e.message.orEmpty(), "$host: $e")
                    }
                    val mapped = kotlin.test.assertFailsWith<kotlinx.io.IOException> { c.get("https://[::ffff:0127.0.0.1]/") }
                    assertTrue("is not an IP address" in mapped.message.orEmpty(), "$mapped")
                    // a proxy could decode these to 127.0.0.1 or another name, past what no_proxy and the loopback rule saw
                    for (host in listOf("%31%32%37.0.0.1", "\uff11\uff12\uff17.0.0.1", "b\u00fccher.test")) {
                        val e = kotlin.test.assertFailsWith<kotlinx.io.IOException>(host) { c.get("https://$host/") }
                        assertTrue("not an ASCII host name" in e.message.orEmpty() || "percent-encoded" in e.message.orEmpty(), "$host: $e")
                    }
                    assertEquals(emptyList(), connectHead(), "the proxy got no CONNECT")
                }
            }
        }

    /**
     * A one-connection CONNECT proxy to 127.0.0.1:[originPort]: answers the CONNECT with [connectResponse], then copies bytes
     * both ways. [block] gets its port and the CONNECT head's lines (once the CONNECT was read).
     */
    internal suspend fun tunnelProxy(
        originPort: Int,
        connectResponse: String = "HTTP/1.1 200 Connection established\r\n\r\n",
        block: suspend (Int, () -> List<String>) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        val head = ArrayList<String>()
        try {
            coroutineScope {
                val proxy =
                    launch {
                        listener.accept().use { s ->
                            val input = s.openReadChannel()
                            val output = s.openWriteChannel(autoFlush = true)
                            while (true) {
                                val line = input.readLine(LineEnding.Lenient) ?: return@launch
                                if (line.isEmpty()) break
                                head += line
                            }
                            connectTcp(selector, InetSocketAddress("127.0.0.1", originPort)).use { o ->
                                output.writeStringUtf8(connectResponse)
                                val oIn = o.openReadChannel()
                                val oOut = o.openWriteChannel(autoFlush = true)
                                coroutineScope {
                                    launch { pump(input, oOut) }
                                    pump(oIn, output)
                                }
                            }
                        }
                    }
                block((listener.localAddress as InetSocketAddress).port) { head.toList() }
                proxy.cancel()
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    private suspend fun pump(
        from: ByteReadChannel,
        to: io.ktor.utils.io.ByteWriteChannel,
    ) {
        runCatching { from.copyAndClose(to) }
    }
}
