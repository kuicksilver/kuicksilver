// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopPreparing
import io.ktor.server.engine.ConnectorType
import io.ktor.server.engine.EngineConnectorBuilder
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLineStrict
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class ServerH1Test {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val get = "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n"

    @Test fun getOverTls() =
        serverTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get(
                            "/",
                        ) { call.respondText("ok ${call.request.httpVersion} ${call.request.local.scheme}") }
                    }
                }
            try {
                assertTrue(port > 0)
                val resp = rawHttp(port, get)
                assertTrue(resp.startsWith("HTTP/1.1 200"), resp)
                assertTrue(resp.endsWith("ok HTTP/1.1 https"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Found by the engine interop bench (kuicksilver-engine-interop): over HTTP/1.1 the remote and local addresses are the
     * IP literals, as over HTTP/2 and HTTP/3, not a name from a reverse DNS lookup (127.0.0.1 read "localhost"), and
     * accepting a connection performs no such lookup. `remoteHost` stays the literal too, unlike Ktor's Netty and CIO
     * engines, whose `remoteHost` is `getHostName()` (by decision: no lookup per request on any protocol).
     */
    @Test fun connectionPointHasIpLiterals() =
        serverTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") {
                            val l = call.request.local
                            call.respondText("${l.remoteAddress}|${l.remoteHost}|${l.localAddress}")
                        }
                    }
                }
            try {
                val resp = rawHttp(port, get)
                assertTrue(resp.endsWith("127.0.0.1|127.0.0.1|127.0.0.1"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun keepAliveTwoRequests() =
        serverTest {
            val (server, port) = tlsServer { routing { get("/") { call.respondText("p=${call.request.local.remotePort}") } } }
            try {
                val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\n\r\n$get")
                val bodies = Regex("p=(\\d+)").findAll(resp).map { it.groupValues[1] }.toList()
                assertEquals(2, bodies.size, resp)
                assertEquals(bodies[0], bodies[1])
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun chunkedResponse() =
        serverTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") {
                            call.respondBytesWriter {
                                writeStringUtf8("a")
                                flush()
                                writeStringUtf8("b")
                            }
                        }
                    }
                }
            try {
                val resp = rawHttp(port, get)
                assertTrue(resp.contains("Transfer-Encoding: chunked"), resp)
                assertTrue(resp.contains("1\r\na\r\n"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun plainHttpConnector() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) { routing { get("/") { call.respondText("plain ${call.request.local.scheme}") } } }
            server.startSuspend(false)
            try {
                val resp =
                    rawHttp(
                        server.engine
                            .resolvedConnectors()
                            .first()
                            .port,
                        get,
                        tls = null,
                    )
                assertTrue(resp.endsWith("plain http"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun identityTurnsPortConnectorIntoTls() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                    tls { identity = ServerFixtures.identity() }
                }) { routing { get("/") { call.respondText("tls ${call.request.local.scheme}") } } }
            server.startSuspend(false)
            try {
                val resp =
                    rawHttp(
                        server.engine
                            .resolvedConnectors()
                            .first()
                            .port,
                        get,
                    )
                assertTrue(resp.endsWith("tls https"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun handshakeFailureClosesOnlyThatConnection() =
        serverTest {
            val (server, port) = tlsServer { routing { get("/") { call.respondText("ok") } } }
            try {
                assertFailsWith<TlsException> {
                    rawHttp(
                        port,
                        get,
                        ServerFixtures.clientTls(trust = TrustConfig.AnchoredCa(listOf(io.kuicksilver.tls.Certificate(TestCerts.otherCa)))),
                    )
                }
                assertTrue(rawHttp(port, get).endsWith("ok"))
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun peerCertificatesOptionalClientAuth() =
        serverTest {
            val (server, port) =
                tlsServer(connector = {
                    tls {
                        clientAuth = ClientAuth.Optional
                        clientTrust = TrustConfig.AnchoredCa(listOf(ServerFixtures.testCa))
                    }
                }) {
                    routing { get("/") { call.respondText("certs=${call.request.peerCertificates.size}") } }
                }
            try {
                rawHttp(port, get).let { assertTrue(it.endsWith("certs=0"), it) }
                val withCert =
                    ServerFixtures.clientTls(
                        identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf()),
                    )
                rawHttp(port, get, withCert).let { assertTrue(!it.endsWith("certs=0"), it) } // the validated chain: leaf and CA
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun stopClosesThePort() =
        serverTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") {
                            delay(50)
                            call.respondText("ok")
                        }
                    }
                }
            assertTrue(rawHttp(port, get).endsWith("ok"))
            server.stop(100, 500)
            assertFailsWith<Throwable> { rawHttp(port, get) }
        }

    /**
     * A graceful stop does not wait for an idle keep-alive client. Before, its connection sat in the request parser until
     * the idle timeout, so `stop(gracePeriod, ...)` took the whole grace period (here 30 s) while any keep-alive client
     * was connected; now the connection closes as soon as accepting stops.
     */
    @Test fun gracefulStopClosesIdleKeepAliveConnections() =
        serverTest {
            val (server, port) = tlsServer { routing { get("/") { call.respondText("ok") } } }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(ServerFixtures.clientTls())
                val w = socket.openWriteChannel(autoFlush = true)
                val r = socket.openReadChannel()
                w.writeStringUtf8("GET / HTTP/1.1\r\nHost: server.test\r\n\r\n")
                assertEquals("HTTP/1.1 200 OK", r.readLineStrict())
                while (r.readLineStrict()?.isNotEmpty() == true) continue // the rest of the head
                assertEquals("ok", r.readByteArray(2).decodeToString())

                withTimeout(10.seconds) { server.stopSuspend(30_000, 40_000) }
                assertEquals(null, r.readLineStrict(), "the idle keep-alive connection is still open after the stop")
                socket.close()
            } finally {
                selector.close()
            }
        }

    /**
     * A graceful stop waits, up to its grace period, for a response in flight, also a large one to a slow client (Ktor's
     * and Go's `Shutdown` semantics). Before, a connection ended as soon as its socket's `close()` had been called, while
     * the socket was still draining the response; once every connection had, the listener's job completed and closed its
     * selector under the sockets still sending, so the response was cut (on main: at 3.5 of 4 MiB, the stop returning
     * after 3.4 s). A connection now ends only once its socket has closed.
     */
    @Test fun negative_gracefulStopWaitsForALargeResponseInFlight() =
        serverTest {
            val size = 4 * 1024 * 1024
            for (tls in listOf(false, true)) {
                val inHandler = CompletableDeferred<Unit>()
                val stopping = CompletableDeferred<Unit>()
                val module: Application.() -> Unit = {
                    monitor.subscribe(ApplicationStopPreparing) { stopping.complete(Unit) }
                    routing {
                        get("/") {
                            inHandler.complete(Unit)
                            stopping.await()
                            call.respondBytesWriter(contentLength = size.toLong()) {
                                val chunk = ByteArray(64 * 1024) { 'x'.code.toByte() }
                                repeat(size / chunk.size) { writeFully(chunk) }
                            }
                        }
                    }
                }
                val (server, port) =
                    if (tls) {
                        tlsServer(configure = { http3 { enabled = false } }, module = module)
                    } else {
                        val s =
                            embeddedServer(Kuicksilver, configure = {
                                connector {
                                    host = "127.0.0.1"
                                    port = 0
                                }
                            }, module = module)
                        s.startSuspend(false)
                        s to
                            s.engine
                                .resolvedConnectors()
                                .first()
                                .port
                    }
                coroutineScope {
                    val response =
                        async {
                            slowHttp(
                                port,
                                "GET / HTTP/1.1\r\nHost: server.test\r\n\r\n",
                                tls = if (tls) ServerFixtures.clientTls() else null,
                                // far slower than the server writes: the response is still draining when its handler returns
                                bytesPerSecond = 1024L * 1024,
                            )
                        }
                    inHandler.await()
                    // a grace period well past the 4 s drain: a stop that ran out of it would cut the response by design
                    withTimeout(30.seconds) { server.stopSuspend(20_000, 25_000) }
                    val text = response.await()
                    val body = text.substringAfter("\r\n\r\n")
                    assertEquals(size, body.length, "tls=$tls: the response in flight was cut at ${body.length} bytes")
                }
            }
        }

    /**
     * A response the server writes once a graceful stop has begun carries `Connection: close` (as Go's `Shutdown` makes
     * its in-flight responses do), so the client knows the connection ends after it rather than finding it closed.
     */
    @Test fun responseDuringGracefulStopSaysConnectionClose() =
        serverTest {
            val inHandler = CompletableDeferred<Unit>()
            val stopping = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer {
                    monitor.subscribe(ApplicationStopPreparing) { stopping.complete(Unit) }
                    routing {
                        get("/") {
                            inHandler.complete(Unit)
                            stopping.await()
                            call.respondText("ok")
                        }
                    }
                }
            coroutineScope {
                val response = async { rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\n\r\n") }
                inHandler.await()
                withTimeout(10.seconds) { server.stopSuspend(30_000, 40_000) }
                val text = response.await()
                assertTrue(text.endsWith("ok"), text)
                assertTrue(text.contains("Connection: close"), text)
            }
        }

    /**
     * A response still streaming when a stop's grace period ends is cut. Its reader must see that: a body delimited by the
     * connection's close (an HTTP/1.0 client, a response of unknown length) counts as complete unless the connection
     * reports an error (RFC 9112 section 8), so the connection ends with a reset, never in order.
     */
    @Test fun negative_aResponseCutByTheStopDoesNotEndAsComplete() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) {
                    routing {
                        get("/") {
                            call.respondBytesWriter {
                                writeStringUtf8("part")
                                flush()
                                kotlinx.coroutines.awaitCancellation()
                            }
                        }
                    }
                }
            server.startSuspend(false)
            val port =
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                val r = socket.openReadChannel()
                socket.openWriteChannel(autoFlush = true).writeStringUtf8("GET / HTTP/1.0\r\n\r\n")
                withTimeout(10.seconds) {
                    assertEquals("HTTP/1.1 200 OK", r.readLineStrict())
                    while (r.readLineStrict()?.isNotEmpty() == true) continue // the rest of the head
                    assertEquals("part", r.readByteArray(4).decodeToString())
                    server.stopSuspend(0, 100)
                    val end = runCatching { r.readAvailable(ByteArray(1), 0, 1) }
                    assertTrue(end.isFailure || r.closedCause != null, "the cut body ended as if complete: ${end.getOrNull()}")
                }
                socket.close()
            } finally {
                selector.close()
            }
        }

    /**
     * Over IPv6 the connection point's addresses are RFC 5952 literals (`::1`, as over HTTP/2 and HTTP/3; java.net's own
     * text is `0:0:0:0:0:0:0:1`), and without a Host field `serverHost` is the local one in brackets, as a Host field
     * writes it (RFC 9110 section 7.2).
     */
    @Test fun connectionPointHasIpv6Literals() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "::1"
                        port = 0
                    }
                }) {
                    routing {
                        get("/") {
                            val l = call.request.local
                            call.respondText("${l.remoteAddress}|${l.remoteHost}|${l.localAddress}|${l.localHost}|${l.serverHost}")
                        }
                    }
                }
            // the host is asked, not the server: its start failing is this test's failure
            if (!ipv6LoopbackAvailable()) {
                return@serverTest io.kuicksilver.ktor.server.contract
                    .skipTest("needs an IPv6 loopback")
            }
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val resp = rawHttp(port, "GET / HTTP/1.0\r\n\r\n", tls = null, host = "::1")
                assertTrue(resp.endsWith("::1|::1|::1|::1|[::1]"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A connector on `::1` listens on `::1` only: an IPv4 connect to its port (another address of this host) is refused.
     */
    @Test fun negative_ipv6ConnectorListensOnItsAddressOnly() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "::1"
                        port = 0
                    }
                }) { routing { get("/") { call.respondText("reached") } } }
            if (!ipv6LoopbackAvailable()) {
                return@serverTest io.kuicksilver.ktor.server.contract
                    .skipTest("needs an IPv6 loopback")
            }
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val v4 = runCatching { rawHttp(port, get, tls = null) }
                assertTrue(v4.isFailure, "127.0.0.1:$port reached the connector bound to ::1: ${v4.getOrNull()}")
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun unsupportedConnectorFailsWithConfig() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connectors.add(
                        EngineConnectorBuilder(ConnectorType.HTTPS).apply {
                            host =
                                "127.0.0.1"
                            ; port = 0
                        },
                    )
                }) { }
            assertFailsWith<TlsException.Config> { server.startSuspend(false) }
            runCatching { server.stop(10, 10) }
        }

    /** Connection events in the order they came, from any thread. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private class Recorder : KuicksilverServerEventListener() {
        val events = MutableStateFlow<List<String>>(emptyList())

        fun note(e: String) = events.update { it + e }

        override fun connectionOpened(
            protocol: HttpProtocolVersion,
            remote: io.ktor.network.sockets.InetSocketAddress?,
        ) = note("opened $protocol")

        /** The client port and cause of each failed handshake. */
        val failedHandshakes = MutableStateFlow<List<Pair<Int?, Throwable>>>(emptyList())

        override fun tlsHandshakeFailed(
            remote: io.ktor.network.sockets.InetSocketAddress?,
            cause: Throwable,
        ) {
            failedHandshakes.update { it + (remote?.port to cause) }
            note("handshake failed")
        }

        override fun connectionRefused(
            protocol: HttpProtocolVersion,
            remote: io.ktor.network.sockets.InetSocketAddress?,
            reason: String,
        ) {
            // the address's bytes, not `hostname`: that may look the name up on the JVM
            note("refused $protocol $reason ${remote?.let { peerAddressBytes(it) }?.let { describeIp(it) }}")
        }
    }

    /**
     * With `tcp { maxConnections = 2 }` and two connections held (accepted, no TLS handshake yet), the connector stops accepting:
     * a third client's connect completes in the OS backlog, and it is answered only once the first connection is closed.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun connectionLimitHoldsTheThirdClientInTheBacklog() =
        serverTest {
            val rec = Recorder()
            val (server, port) =
                tlsServer({
                    tcp { maxConnections = 2 }
                    observability { eventListener = rec }
                }) { routing { get("/") { call.respondText("ok") } } }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val held =
                    List(2) {
                        connectTcp(
                            selector,
                            io.ktor.network.sockets
                                .InetSocketAddress("127.0.0.1", port),
                        )
                    }
                withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 2 } }
                assertEquals(2L, KuicksilverServerProbe.snapshot(server.engine)["server.tcpConnections"])
                coroutineScope {
                    // on its own threads: under runBlocking an async would start only once this coroutine suspends
                    val third = async(Dispatchers.IO) { rawHttp(port, get) }
                    yield()
                    // a negative over real sockets: the third client is given a second to be (wrongly) accepted and served
                    assertNull(withTimeoutOrNull(1.seconds) { third.await() }, "the third client was served at the limit")
                    assertEquals(2, server.engine.openTcpSockets.value, "the third client was accepted at the limit")
                    assertEquals(emptyList(), rec.events.value.filter { it.startsWith("opened") }, "a handshake completed at the limit")
                    rec.note("first closed")
                    held[0].close()
                    val response = withTimeout(30.seconds) { third.await() }
                    assertTrue(response.startsWith("HTTP/1.1 200"), response)
                }
                assertEquals(listOf("first closed", "opened HTTP/1.1"), rec.events.value.filter { it != "handshake failed" })
                held[1].close()
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }

    /**
     * With `tcp { maxConnectionsPerIp = 1 }`, a second connection from 127.0.0.1 while one is held is closed at accept, before
     * any TLS work (no handshake failure is reported for it, and its client sees the close at once, not after its own
     * handshake timeout), and reported as refused for the per-IP limit; once the first is gone the address is served again.
     * The held connection never sends a ClientHello: on a slow runner its own handshake may time out (the server's TLS
     * handshake timeout, 10 s) before the end, which says nothing about the refusal, so only that failure is let through.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun negative_perIpLimitRefusesAtAcceptBeforeTls() =
        serverTest {
            val rec = Recorder()
            val (server, port) =
                tlsServer({
                    tcp { maxConnectionsPerIp = 1 }
                    observability { eventListener = rec }
                }) { routing { get("/") { call.respondText("ok") } } }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val held =
                    connectTcp(
                        selector,
                        io.ktor.network.sockets
                            .InetSocketAddress("127.0.0.1", port),
                    )
                val heldPort = (held.localAddress as io.ktor.network.sockets.InetSocketAddress).port
                withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 1 } }
                // within the client's own TLS handshake timeout (10 s): a client that waited it out never saw the refusal
                val second =
                    assertNotNull(
                        withTimeoutOrNull(5.seconds) { runCatching { rawHttp(port, get) } },
                        "the refused client did not see its connection closed",
                    )
                assertTrue(second.isFailure, "the second connection from 127.0.0.1 was served")
                withTimeout(10.seconds) { server.engine.refusedPerIp.first { it == 1L } }
                assertEquals(listOf("refused HTTP/1.1 per-IP limit 127.0.0.1"), rec.events.value.filter { it != "handshake failed" })
                assertEquals(1L, KuicksilverServerProbe.snapshot(server.engine)["server.tcpRefusedPerIp"])
                val failed = rec.failedHandshakes.value
                assertEquals(emptyList(), failed.filter { (from, _) -> from != heldPort }, "a handshake failed for the refused client")
                assertTrue(
                    failed.all { (_, cause) -> "timed out" in cause.message.orEmpty() },
                    "the held connection failed before it was closed, not by its own handshake timeout: $failed",
                )
                held.close()
                server.engine.awaitTcpConnections(0)
                // every connection has ended: a handshake begun on the refused one would have reported by now
                val failedAfter = rec.failedHandshakes.value
                assertEquals(emptyList(), failedAfter.filter { (from, _) -> from != heldPort }, "a handshake failed for the refused client")
                assertTrue(rawHttp(port, get).startsWith("HTTP/1.1 200"))
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }

    /**
     * Self-attack on `observability { logger }`: a logger whose `log` throws, or whose `isEnabled` throws, takes the engine's
     * lines (here the per-IP refusals, logged from the accept loop, and the start's) without ending anything: refused
     * clients keep being refused, and once the held connection is gone the address is served again. The logger was called,
     * so its exception went through the engine's guard.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun negative_aThrowingLoggerDoesNotStopTheListener() =
        serverTest {
            for (throwIn in listOf("log", "isEnabled")) {
                val calls = kotlin.concurrent.atomics.AtomicInt(0)
                val failing =
                    object : io.kuicksilver.quic.KuicksilverLogger {
                        override fun isEnabled(level: io.kuicksilver.quic.LogLevel): Boolean {
                            if (throwIn == "isEnabled") {
                                calls.incrementAndFetch()
                                throw IllegalStateException("isEnabled fails")
                            }
                            return true
                        }

                        override fun log(
                            level: io.kuicksilver.quic.LogLevel,
                            message: String,
                            cause: Throwable?,
                        ) {
                            calls.incrementAndFetch()
                            throw kotlinx.coroutines.CancellationException("log fails")
                        }
                    }
                val (server, port) =
                    tlsServer({
                        tcp { maxConnectionsPerIp = 1 }
                        observability { logger = failing }
                    }) { routing { get("/") { call.respondText("ok") } } }
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    val held = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 1 } }
                    repeat(3) {
                        assertTrue(withTimeout(10.seconds) { runCatching { rawHttp(port, get) } }.isFailure, "$throwIn: refused")
                    }
                    withTimeout(10.seconds) { server.engine.refusedPerIp.first { it == 3L } }
                    assertTrue(calls.load() > 0, "$throwIn: the logger was called")
                    held.close()
                    server.engine.awaitTcpConnections(0)
                    assertTrue(rawHttp(port, get).startsWith("HTTP/1.1 200"), "$throwIn: the listener still serves")
                } finally {
                    selector.close()
                    server.stop(100, 500)
                }
            }
        }

    /**
     * The same for `environment.log`, where the engine's lines go by default: one that throws at the engine's lines of the
     * start and at the refusals the accept loop logs fails no start and ends no listener.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun negative_aThrowingApplicationLogDoesNotStopTheListener() =
        serverTest {
            val calls = kotlin.concurrent.atomics.AtomicInt(0)
            val failing =
                object : io.ktor.util.logging.Logger by io.ktor.util.logging
                    .KtorSimpleLogger("io.kuicksilver.test") {
                    override fun warn(message: String) = fail()

                    // Ktor's own lines of a start are not the engine's
                    override fun info(message: String) = if ("HTTP/3" in message) fail() else Unit

                    private fun fail() {
                        calls.incrementAndFetch()
                        throw IllegalStateException("log fails")
                    }
                }
            val (server, port) =
                tlsServer({ tcp { maxConnectionsPerIp = 1 } }, log = failing) { routing { get("/") { call.respondText("ok") } } }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val held = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 1 } }
                assertTrue(withTimeout(10.seconds) { runCatching { rawHttp(port, get) } }.isFailure, "refused")
                withTimeout(10.seconds) { server.engine.refusedPerIp.first { it == 1L } }
                assertTrue(calls.load() > 0, "the logger was called")
                held.close()
                server.engine.awaitTcpConnections(0)
                assertTrue(rawHttp(port, get).startsWith("HTTP/1.1 200"), "the listener still serves")
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }

    /**
     * A call whose client dropped the connection under it ends quietly: no warning or error in the application log (never
     * Ktor's "Unhandled server error"), and the call still ends with a cause. HTTP/1.1 tells a handler that neither reads
     * nor writes nothing of the drop, so it runs on until the server's stop cancels it: the cancelled call takes the
     * engine's quiet path (the call phase keeps the failure, the HTTP/1.1 call site throws it after the pipeline).
     */
    @Test fun negative_stopCancellingAHeldH1CallIsNotAServerError() =
        serverTest {
            val log = CapturedLog()
            val ended = CompletableDeferred<Throwable?>()
            val started = CompletableDeferred<Unit>()
            val events =
                object : KuicksilverServerEventListener() {
                    override fun requestEnded(
                        protocol: HttpProtocolVersion,
                        call: io.ktor.server.application.ApplicationCall,
                        cause: Throwable?,
                    ) {
                        ended.complete(cause)
                    }
                }
            val (server, port) =
                tlsServer(configure = { observability { eventListener = events } }, log = log) {
                    routing {
                        get("/") {
                            started.complete(Unit)
                            kotlinx.coroutines.awaitCancellation()
                        }
                    }
                }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(ServerFixtures.clientTls())
                val w = socket.openWriteChannel(autoFlush = true)
                val r = socket.openReadChannel()
                w.writeStringUtf8("GET / HTTP/1.1\r\nHost: server.test\r\n\r\n")
                withTimeout(10.seconds) { started.await() }
                socket.close() // mid-call
                r.cancel(null)
                withTimeout(10.seconds) { server.stopSuspend(100, 500) }
                val cause = withTimeout(10.seconds) { ended.await() }
                assertNotNull(cause, "the dropped call ends with a cause")
                assertEquals(emptyList(), log.callLines, "a dropped client is not a server error")
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }
}
