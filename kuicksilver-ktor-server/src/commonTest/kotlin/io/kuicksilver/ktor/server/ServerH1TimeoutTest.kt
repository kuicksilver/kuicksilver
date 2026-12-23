// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The engine's request-head deadline on real sockets (`requestHeaderTimeout`); the timing itself is covered on
 * virtual time by `h1.H1PipelineTimeoutTest`. Each test waits for the server to close, about one second.
 */
class ServerH1TimeoutTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * A client that connects to a TLS connector and never starts the handshake is closed at the deadline, with the alerts of a
     * handshake given up (RFC 9846 section 6.1: user_canceled, then close_notify).
     */
    @Test fun negative_silentClientOnTlsConnectorIsClosed() =
        serverTest {
            val (server, port) =
                tlsServer(
                    configure = { requestHeaderTimeout = 1.seconds },
                ) { routing { get("/") { call.respondText("ok") } } }
            try {
                val received = withTimeout(10.seconds) { rawHttp(port, "", tls = null) }
                val alert = "\u0015\u0003\u0003\u0000\u0002\u0001" // a plaintext alert record, level warning; its code follows
                assertEquals("${alert}\u005a${alert}\u0000", received)
            } finally {
                server.stop(100, 500)
            }
        }

    /** A real ClientHello, as the TLS client sends it: caught by a plain listener that never answers. */
    private suspend fun clientHello(selector: SelectorManager): ByteArray {
        val listener =
            io.kuicksilver.ktor.network
                .bindTcp(selector, "127.0.0.1", 0)
        try {
            val port = (listener.localAddress as InetSocketAddress).port
            return coroutineScope {
                val client =
                    launch { runCatching { connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(ServerFixtures.clientTls()) } }
                val accepted = listener.accept()
                try {
                    val input = accepted.openReadChannel()
                    val head = input.readByteArray(5) // the TLS record header: its length in bytes 3 and 4
                    val body = input.readByteArray(((head[3].toInt() and 0xff) shl 8) or (head[4].toInt() and 0xff))
                    head + body
                } finally {
                    client.cancel()
                    accepted.close()
                }
            }
        } finally {
            listener.close()
        }
    }

    /**
     * A client that sends its ClientHello and then neither reads nor answers fails the handshake at the request-head
     * deadline, and its socket is released, so its `tcp { maxConnections }` slot comes back: with the limit at 1, the next
     * client is served. (On loopback the handshake's output fits the send buffer, so this does not tell the bounded close
     * from a plain one; `CloseWithinTest` covers the bound.)
     */
    @Test fun negative_unfinishedTlsHandshakeReleasesItsSocket() =
        serverTest {
            val (server, port) =
                tlsServer(
                    configure = {
                        requestHeaderTimeout = 1.seconds
                        tcp { maxConnections = 1 }
                    },
                ) { routing { get("/") { call.respondText("ok") } } }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val hello = clientHello(selector)
                val stuck = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                try {
                    val w = stuck.openWriteChannel()
                    w.writeFully(hello)
                    w.flush()
                    withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 1 } }
                    withTimeout(15.seconds) { server.engine.openTcpSockets.first { it == 0 } }
                    val answer =
                        withTimeout(15.seconds) { rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n") }
                    assertTrue(answer.startsWith("HTTP/1.1 200"), answer)
                } finally {
                    stuck.close()
                }
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }

    /**
     * The TLS handshake is part of the first request's head: `requestHeaderTimeout` bounds it, not a shorter deadline
     * of the TLS layer (`TlsConfig.handshakeTimeout`, 10 s). Before, a client whose handshake took longer than 10 s (its
     * Finished retransmitted on a lossy 200 ms path) was cut after it had sent its request, which it saw as the connection
     * closed before any response. Here a client sends its ClientHello and stalls, with a 20 s head deadline: the connection
     * is still open 12 s after it was accepted (2 s past the TLS layer's deadline), and closed by the head deadline (8 s
     * later, with room to spare). Takes some 20 s.
     */
    @Test fun slowTlsHandshakeIsBoundedByTheHeadDeadlineOnly() =
        serverTest {
            val (server, port) =
                tlsServer(
                    configure = { requestHeaderTimeout = 20.seconds },
                ) { routing { get("/") { call.respondText("ok") } } }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val hello = clientHello(selector)
                val stuck = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                try {
                    val w = stuck.openWriteChannel()
                    w.writeFully(hello)
                    w.flush()
                    withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 1 } }
                    // open 2 s past the TLS layer's 10 s (counted from the accept, a moment before the count above)
                    assertFailsWith<kotlinx.coroutines.TimeoutCancellationException> {
                        withTimeout(12.seconds) { server.engine.openTcpSockets.first { it == 0 } }
                    }
                    withTimeout(20.seconds) { server.engine.openTcpSockets.first { it == 0 } }
                } finally {
                    stuck.close()
                }
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }

    /** A head left unfinished on a plain connector gets 408 and the connection closes. */
    @Test fun negative_unfinishedHeadGets408() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    requestHeaderTimeout = 1.seconds
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) { routing { get("/") { call.respondText("ok") } } }
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val received = withTimeout(10.seconds) { rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\n", tls = null) }
                assertTrue(received.startsWith("HTTP/1.1 408 "), received)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A client that asks for a large response and never reads it (send-side slowloris) is disconnected about the idle
     * timeout after the socket stopped taking data, on a plain and on a TLS connector: the engine reports the connection
     * closed, and the client, once it reads, finds the connection reset. Before, the response writer and the socket's
     * close waited for the client for ever. The client is the engines' own socket ([connectTcp]), which turns a write to a
     * reset connection into an error: ktor-network's Kotlin/Native socket lets it raise SIGPIPE, which ends the process.
     */
    @Test fun negative_clientThatNeverReadsIsDisconnected() =
        serverTest {
            for (tls in listOf(false, true)) {
                val closed = CompletableDeferred<Unit>()
                val events =
                    object : KuicksilverServerEventListener() {
                        override fun connectionClosed(
                            protocol: HttpProtocolVersion,
                            remote: InetSocketAddress?,
                        ) {
                            closed.complete(Unit)
                        }
                    }
                val large: Application.() -> Unit = {
                    routing {
                        get("/large") {
                            call.respondBytesWriter {
                                val chunk = ByteArray(64 * 1024)
                                repeat(4096) { writeFully(chunk) } // 256 MiB
                            }
                        }
                    }
                }
                val configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {
                    tcp { idleTimeout = 1.seconds }
                    sendStallTimeoutForTest = 1.seconds
                    observability { eventListener = events }
                }
                val (server, port) =
                    if (tls) {
                        tlsServer(configure, module = large)
                    } else {
                        val s =
                            embeddedServer(Kuicksilver, configure = {
                                configure()
                                connector {
                                    host = "127.0.0.1"
                                    port = 0
                                }
                            }, module = large)
                        s.startSuspend(false)
                        s to
                            s.engine
                                .resolvedConnectors()
                                .first()
                                .port
                    }
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                    val socket: Socket = if (tls) tcp.tls(ServerFixtures.clientTls()) else tcp
                    val w = socket.openWriteChannel(autoFlush = true)
                    val r = (socket as? io.kuicksilver.ktor.network.TlsSocket)?.openReadChannel() ?: socket.openReadChannel()
                    w.writeStringUtf8("GET /large HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    w.flush()
                    withTimeout(20.seconds) { closed.await() }
                    // what the kernel had taken may still be readable; then the connection is reset (or ends), it does not hang
                    withTimeout(20.seconds) {
                        val b = ByteArray(1 shl 16)
                        try {
                            while (r.readAvailable(b, 0, b.size) >= 0) continue
                        } catch (e: Exception) {
                            // the reset: an IOException on the JVM, a PosixException on Kotlin/Native
                            if (e is CancellationException) throw e
                        }
                    }
                    socket.close()
                } finally {
                    selector.close()
                    server.stop(100, 500)
                }
            }
        }

    /**
     * Connections cut because their clients do not read release their sockets, on a plain and on a TLS connector, and
     * `connectionClosed` comes only after that. Before, the abort of a TLS connection cancelled the raw socket's job
     * before the raw socket was closed, so it never closed its descriptor (review of 8121231e0: 9 of 16 TLS sockets still
     * open after their `connectionClosed`).
     */
    @Test fun negative_abortedConnectionsReleaseTheirSockets() =
        serverTest {
            for (tls in listOf(false, true)) {
                val clients = 16
                val closed = Channel<Unit>(Channel.UNLIMITED)
                val events =
                    object : KuicksilverServerEventListener() {
                        override fun connectionClosed(
                            protocol: HttpProtocolVersion,
                            remote: InetSocketAddress?,
                        ) {
                            closed.trySend(Unit)
                        }
                    }
                val (server, port) =
                    largeResponseServer(tls) {
                        tcp { idleTimeout = 1.seconds }
                        sendStallTimeoutForTest = 1.seconds
                        observability { eventListener = events }
                    }
                val selector = SelectorManager(Dispatchers.IO)
                val sockets = ArrayList<Socket>()
                try {
                    repeat(clients) {
                        // the engines' own socket: the aborts reset these connections, and a write to one (the TLS
                        // close_notify) must fail, not raise SIGPIPE as ktor-network's Kotlin/Native socket lets it
                        val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                        // the client waits for its handshake as long as the server allows one (the request-head deadline):
                        // with the client's own 10 s, a loaded host (a Windows VM, the earlier connections' responses being
                        // written meanwhile) failed the test with "TLS handshake timed out after 10s" before any abort
                        val handshake = server.engine.configuration.requestHeaderTimeout
                        val socket: Socket = if (tls) tcp.tls(ServerFixtures.clientTls(handshakeTimeout = handshake)) else tcp
                        sockets += socket
                        val w = socket.openWriteChannel(autoFlush = true)
                        w.writeStringUtf8("GET /large HTTP/1.1\r\nHost: server.test\r\n\r\n")
                        w.flush()
                    }
                    withTimeout(30.seconds) { repeat(clients) { closed.receive() } }
                    assertEquals(0, server.engine.openTcpSockets.value, "server sockets still open after connectionClosed (tls=$tls)")
                } finally {
                    sockets.forEach { it.close() }
                    selector.close()
                    server.stop(100, 500)
                }
            }
        }

    /** A server with `GET /large?mib=N` (N MiB, 256 by default), on a plain or a TLS connector without HTTP/3. */
    private suspend fun largeResponseServer(
        tls: Boolean,
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit,
    ): Pair<Server, Int> {
        val large: Application.() -> Unit = {
            routing {
                get("/large") {
                    val mib = call.request.queryParameters["mib"]?.toInt() ?: 256
                    call.respondBytesWriter(contentLength = mib * 1024L * 1024) {
                        val chunk = ByteArray(64 * 1024) { 'x'.code.toByte() }
                        repeat(mib * 16) { writeFully(chunk) }
                    }
                }
            }
        }
        if (tls) {
            return tlsServer({
                http3 { enabled = false }
                configure()
            }, module = large)
        }
        val s =
            embeddedServer(Kuicksilver, configure = {
                configure()
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
            }, module = large)
        s.startSuspend(false)
        return s to
            s.engine
                .resolvedConnectors()
                .first()
                .port
    }

    /**
     * A slow client's last response is not cut by the close: with a 1 s idle timeout, a client reading 512 KiB/s (plain) or
     * 1 MiB/s (TLS) through a 64 KiB receive buffer gets the whole of a 4 MiB (plain) or 8 MiB (TLS) `Connection: close`
     * response, which takes seconds to drain after the engine has handed it all to the socket (sizes and rates that fail
     * with a close bounded by the idle timeout). The close bound is the stall deadline on progress, not a fixed time. Before,
     * the close was aborted after the idle timeout.
     *
     * The stall deadline (15 s here) has to outlast the client's own buffering: ktor's socket reader takes up to 1 MiB
     * (and the TLS layer as much again) before the client reads it, and refills only once that is nearly drained, so the
     * server's socket takes nothing for that buffer's worth of reading, about 2 s here. With 3 s, and a reader that a
     * pause per read made four times slower on Windows, those gaps passed the deadline and the close was aborted.
     */
    @Test fun negative_slowReaderGetsTheWholeClosingResponse() =
        serverTest {
            for (tls in listOf(false, true)) {
                val mib = if (tls) 8 else 4
                val (server, port) =
                    largeResponseServer(tls) {
                        tcp { idleTimeout = 1.seconds }
                        sendStallTimeoutForTest = 15.seconds
                    }
                try {
                    val text =
                        slowHttp(
                            port,
                            "GET /large?mib=$mib HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n",
                            tls = if (tls) ServerFixtures.clientTls() else null,
                            bytesPerSecond = if (tls) 1024L * 1024 else 512L * 1024,
                        )
                    val body = text.substringAfter("\r\n\r\n").length
                    assertEquals(mib * 1024 * 1024, body, "tls=$tls: the closing response was cut at $body bytes")
                } finally {
                    server.stop(100, 500)
                }
            }
        }

    /**
     * A request body that stops arriving (slow POST, R.U.D.Y.): after the idle timeout without a byte, the handler's read
     * fails, the client gets `408 Request Timeout` with `Connection: close`, and the connection closes. Before, the
     * handler waited for the rest of the body for ever.
     */
    @Test fun negative_stalledRequestBodyGets408() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    tcp { idleTimeout = 1.seconds }
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) { routing { post("/echo") { call.respondText(call.receiveText()) } } }
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val received =
                    withTimeout(10.seconds) {
                        rawHttp(port, "POST /echo HTTP/1.1\r\nHost: server.test\r\nContent-Length: 100\r\n\r\n0123456789", tls = null)
                    }
                assertTrue(received.startsWith("HTTP/1.1 408 "), received)
                assertTrue(received.contains("\r\nConnection: close\r\n"), received)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * `Expect: 100-continue` through the engine: the body deadline starts when the engine has sent `100 Continue` (as the
     * handler asks for the body), so a client that then sends nothing gets 408 after the idle timeout.
     */
    @Test fun negative_bodyThatNeverFollowsContinueGets408() =
        serverTest {
            val server =
                embeddedServer(Kuicksilver, configure = {
                    tcp { idleTimeout = 1.seconds }
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) { routing { post("/echo") { call.respondText(call.receiveText()) } } }
            server.startSuspend(false)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val received =
                    withTimeout(10.seconds) {
                        rawHttp(
                            port,
                            "POST /echo HTTP/1.1\r\nHost: server.test\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
                            tls = null,
                        )
                    }
                assertTrue(received.startsWith("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 408 "), received)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun requestHeaderTimeoutMustBePositive() {
        val c = KuicksilverApplicationEngine.Configuration()
        assertEquals(30.seconds, c.requestHeaderTimeout)
        for (bad in listOf(kotlin.time.Duration.ZERO, (-1).seconds, kotlin.time.Duration.INFINITE)) {
            val e = assertFailsWith<IllegalArgumentException> { c.requestHeaderTimeout = bad }
            assertEquals("requestHeaderTimeout must be a positive, finite duration", e.message)
        }
    }
}
