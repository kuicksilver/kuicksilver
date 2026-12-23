// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationStopPreparing
import io.ktor.server.application.install
import io.ktor.server.engine.connector
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.Frame
import io.ktor.websocket.RawWebSocket
import io.ktor.websocket.readText
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.runtime.H2ClientConnection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.http3Request
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Handlers may block their thread (JDBC, a body read with a blocking stream), and as many of them at once as
 * `Dispatchers.IO` has threads ([IO_THREADS]): the engine goes on meanwhile ([KuicksilverApplicationEngine.engineDispatcher]).
 * It accepts, reads, answers Pings, keeps its deadlines and stops, and so delivers what the handlers are blocked for.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
class ServerBlockedHandlersTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Handlers blocked right now. */
    private val blocked = MutableStateFlow(0)

    /** Ends every blocked handler: a test that failed must not leave the process without its threads. */
    private val over = Job()

    /**
     * Blocks the calling thread for [wait], as a blocking stream or driver does. Where calls have threads beside
     * `Dispatchers.IO` ([callDispatcher]) it blocks one of `Dispatchers.IO` as well: neither may hold up the engine.
     */
    private fun <T> blocking(wait: suspend () -> T): T =
        if (callDispatcher === Dispatchers.IO) {
            blockingCallThread(wait)
        } else {
            runBlocking { withContext(Dispatchers.IO) { blockingCallThread(wait) } }
        }

    /** Blocks the calling thread only. */
    private fun <T> blockingCallThread(wait: suspend () -> T): T {
        blocked.update { it + 1 }
        try {
            return runBlocking {
                val waiting = coroutineContext.job
                val handle = over.invokeOnCompletion { waiting.cancel() }
                try {
                    wait()
                } finally {
                    handle.dispose()
                }
            }
        } finally {
            blocked.update { it - 1 }
        }
    }

    private suspend fun awaitAllBlocked() = withTimeout(20.seconds) { blocked.first { it == IO_THREADS } }

    /** One client connection over cleartext TCP. */
    private class Client(
        val socket: Socket,
    ) {
        val input: ByteReadChannel = socket.openReadChannel()
        val output: ByteWriteChannel = socket.openWriteChannel()

        suspend fun send(text: String) {
            output.writeStringUtf8(text)
            output.flush()
        }

        /** The next response's head. */
        suspend fun head(): List<String> {
            val lines = ArrayList<String>()
            while (true) {
                val line = input.readLine(LineEnding.Lenient) ?: break
                if (line.isEmpty()) break
                lines += line
            }
            return lines
        }
    }

    /** A cleartext server and [block] with a function that connects to it. */
    private suspend fun plain(
        idle: Duration,
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
        module: Application.() -> Unit,
        block: suspend (connect: suspend () -> Client) -> Unit,
    ) {
        val server =
            kuicksilverServer(null, configure = {
                tcp { idleTimeout = idle }
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
                configure()
            }, module = module)
        server.startSuspend(false)
        val selector: SelectorManager = engineSelector(Dispatchers.IO)
        val clients = ArrayList<Client>()
        try {
            val at =
                InetSocketAddress(
                    "127.0.0.1",
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port,
                )
            block { Client(connectTcp(selector, at)).also { clients += it } }
        } finally {
            over.complete()
            for (c in clients) c.socket.close()
            withTimeout(10.seconds) { for (c in clients) c.socket.socketContext.join() }
            selector.close()
            server.stopSuspend(100, 2_000)
        }
    }

    private val bodyRoutes: Application.() -> Unit = {
        routing {
            post("/body") { call.respondText("got " + blocking { call.receiveChannel().readByteArray(10).decodeToString() }) }
            get("/") { call.respondText("hello") }
        }
    }

    private suspend fun uploads(connect: suspend () -> Client): List<Client> =
        List(IO_THREADS) {
            connect().also { it.send("POST /body HTTP/1.1\r\nHost: s\r\nContent-Length: 10\r\nConnection: close\r\n\r\n") }
        }

    /** Every thread of the handlers waits for a body: each still gets its deadline, and the client its 408. */
    @Test fun negative_aBodyThatNeverComesEndsAtItsDeadlineWhileEveryHandlerBlocks() =
        serverTest {
            plain(idle = 1.seconds, module = bodyRoutes) { connect ->
                val clients = uploads(connect)
                withTimeout(20.seconds) {
                    for (c in clients) assertEquals("HTTP/1.1 408 Request Timeout", c.head().firstOrNull())
                }
                withTimeout(20.seconds) { blocked.first { it == 0 } }
                val c = connect()
                c.send("GET / HTTP/1.1\r\nHost: s\r\n\r\n")
                assertEquals("HTTP/1.1 200 OK", withTimeout(20.seconds) { c.head() }.firstOrNull())
            }
        }

    /** The bytes the blocked handlers wait for arrive, and a request that comes meanwhile is accepted and read. */
    @Test fun bodiesReachHandlersThatBlockEveryThread() =
        serverTest {
            val asked = MutableStateFlow(0)
            val count: KuicksilverApplicationEngine.Configuration.() -> Unit = { h1BeforeApplicationForTest = { asked.update { it + 1 } } }
            plain(idle = 60.seconds, configure = count, module = bodyRoutes) { connect ->
                val clients = uploads(connect)
                awaitAllBlocked()
                val other = connect()
                other.send("GET / HTTP/1.1\r\nHost: s\r\n\r\n")
                withTimeout(20.seconds) { asked.first { it == IO_THREADS + 1 } }
                for (c in clients) c.send("0123456789")
                withTimeout(20.seconds) {
                    for (c in clients) {
                        assertEquals("HTTP/1.1 200 OK", c.head().firstOrNull())
                        assertEquals("got 0123456789", c.input.readByteArray(14).decodeToString())
                    }
                    assertEquals("HTTP/1.1 200 OK", other.head().firstOrNull())
                }
            }
        }

    /** The clients go away: the blocked handlers learn of it, and the server serves on. */
    @Test fun negative_handlersThatBlockEveryThreadLearnThatTheirClientsAreGone() =
        serverTest {
            plain(idle = 60.seconds, module = bodyRoutes) { connect ->
                val clients = uploads(connect)
                awaitAllBlocked()
                for (c in clients) c.socket.close()
                withTimeout(20.seconds) { blocked.first { it == 0 } }
                val c = connect()
                c.send("GET / HTTP/1.1\r\nHost: s\r\n\r\n")
                assertEquals("HTTP/1.1 200 OK", withTimeout(20.seconds) { c.head() }.firstOrNull())
            }
        }

    /** Sessions whose handler blocks for one message and answers it. */
    private fun Application.blockingSessions() {
        install(WebSockets)
        routing {
            webSocket("/ws") {
                val text = blocking { (incoming.receive() as Frame.Text).readText() }
                send(Frame.Text("got $text"))
            }
        }
    }

    /**
     * WebSocket handlers that block for the next message: Ktor runs a session's handler and its frame loops on one context,
     * which the engine tells apart ([UpgradeDispatcher]). Pings are answered and messages arrive.
     */
    @Test fun framesReachWebSocketHandlersThatBlockEveryThread() =
        serverTest {
            plain(idle = 60.seconds, module = { blockingSessions() }) { connect ->
                val clients =
                    List(IO_THREADS) {
                        connect().also {
                            it.send(
                                "GET /ws HTTP/1.1\r\nHost: s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
                                    "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                            )
                            assertEquals("HTTP/1.1 101 Switching Protocols", withTimeout(20.seconds) { it.head() }.firstOrNull())
                        }
                    }
                awaitAllBlocked()
                for (c in clients) {
                    c.frame(0x9, "ping")
                    assertEquals(0xA to "ping", withTimeout(20.seconds) { c.frame() })
                }
                assertEquals(IO_THREADS, blocked.value)
                for (c in clients) c.frame(0x1, "hi")
                for (c in clients) assertEquals(0x1 to "got hi", withTimeout(20.seconds) { c.frame() })
            }
        }

    /** The same over HTTP/2 (RFC 8441), all on one connection. */
    @Test fun framesReachWebSocketHandlersThatBlockEveryThreadOverHttp2() =
        serverTest {
            val (server, port) = h2TlsServer { blockingSessions() }
            val selector = engineSelector(Dispatchers.IO)
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            try {
                val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(ServerFixtures.clientTls(alpn = listOf("h2")))
                val c =
                    H2ClientConnection.start(
                        socket.openReadChannel(),
                        socket.openWriteChannel(),
                        Http2Settings.Default,
                        scope,
                        Duration.INFINITE,
                        { socket.close() },
                        {},
                    )
                try {
                    withTimeout(20.seconds) { c.awaitServerSettings() }
                    talk(scope) {
                        assertTrue(c.tryReserve())
                        val version = listOf("sec-websocket-version" to "13")
                        val stream = c.open("CONNECT", "https", "server.test", "/ws", version, endStream = false, protocol = "websocket")
                        assertEquals(200, stream.response().status)
                        val output = ByteChannel()
                        scope.launch { runCatching { stream.sendBody(output, stallMillis = null) { error("no stall") } } }
                        stream.body to output
                    }
                } finally {
                    over.complete()
                    c.abort(IOException("the test is over"))
                    socket.close()
                }
            } finally {
                over.complete()
                scope.cancel()
                selector.close()
                server.stop(100, 2_000)
            }
        }

    /** The same over HTTP/3 (RFC 9220), all on one connection. */
    @Test fun framesReachWebSocketHandlersThatBlockEveryThreadOverHttp3() =
        h3ServerTest {
            val (server, port) = tlsServer { blockingSessions() }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val request =
                http3Request("CONNECT", "server.test", "/ws") { headers = Http3Headers.of("sec-websocket-version" to "13") }
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                talk(scope) { c.connect(request, "websocket").let { it.input to it.output } }
            } finally {
                over.complete()
                scope.cancel()
                ep.close()
                server.stop(100, 2_000)
            }
        }

    /** As many sessions as there are threads, each blocking one; then a message to each, and its answer. */
    private suspend fun talk(
        scope: CoroutineScope,
        open: suspend () -> Pair<ByteReadChannel, ByteWriteChannel>,
    ) {
        val job = SupervisorJob(scope.coroutineContext.job)
        try {
            val sessions =
                List(IO_THREADS) {
                    val (input, output) = withTimeout(20.seconds) { open() }
                    RawWebSocket(input, output, masking = true, coroutineContext = scope.coroutineContext + job)
                }
            awaitAllBlocked()
            for (s in sessions) s.send(Frame.Text("hi"))
            for (s in sessions) assertEquals("got hi", (withTimeout(20.seconds) { s.incoming.receive() } as Frame.Text).readText())
        } finally {
            // before the connection is cut under them: a raw session's reader rethrows that, uncaught
            job.cancelAndJoin()
        }
    }

    /** A short client frame, masked with zeros. */
    private suspend fun Client.frame(
        opcode: Int,
        text: String,
    ) {
        output.writeFully(byteArrayOf((0x80 or opcode).toByte(), (0x80 or text.length).toByte(), 0, 0, 0, 0) + text.encodeToByteArray())
        output.flush()
    }

    /** The server's next frame, a short one: its opcode and text. */
    private suspend fun Client.frame(): Pair<Int, String> {
        val head = input.readByteArray(2)
        return (head[0].toInt() and 0x0f) to input.readByteArray(head[1].toInt()).decodeToString()
    }

    /** One HTTP/2 connection whose streams block every handler thread: its PING is answered, and so is a new connection's. */
    @Test fun http2AnswersPingsWhileEveryHandlerBlocks() =
        serverTest {
            val release = Job()
            val (server, port) = h2TlsServer { routing { get("/") { call.respondText(blocking { release.join().let { "done" } }) } } }
            try {
                RawH2Client.connect(port).use { client ->
                    client.preface()
                    repeat(IO_THREADS) { client.headers(1 + 2 * it, RawH2Client.get()) }
                    awaitAllBlocked()
                    val ping = ByteArray(8) { it.toByte() }

                    fun isAck(f: RawFrame) = f.type == RawFrame.PING && f.flags and 0x1 != 0 && f.payload.contentEquals(ping)
                    client.write(RawH2Client.frame(RawFrame.PING, 0, 0, ping))
                    assertNotNull(client.await(20.seconds) { isAck(it) })
                    RawH2Client.connect(port).use { other ->
                        other.preface()
                        other.write(RawH2Client.frame(RawFrame.PING, 0, 0, ping))
                        assertNotNull(other.await(20.seconds) { isAck(it) })
                    }
                    assertEquals(IO_THREADS, blocked.value)
                    release.complete()
                    var ended = 0
                    client.await(20.seconds) { it.endStream && it.type == RawFrame.DATA && ++ended == IO_THREADS }
                    assertEquals(IO_THREADS, ended)
                }
            } finally {
                over.complete()
                server.stopSuspend(100, 2_000)
            }
        }

    /**
     * One HTTP/3 connection blocks every handler thread. Another one stays (its PINGs are acknowledged), a third is made, and
     * the server's stop runs: the application hears of it, the clients get GOAWAY and the close, and the port is free, all
     * while the handlers still block.
     */
    @Test fun http3ReceivesAndStopsWhileEveryHandlerBlocks() =
        h3ServerTest {
            val release = Job()
            val stopHeard = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer {
                    monitor.subscribe(ApplicationStopPreparing) { stopHeard.complete(Unit) }
                    routing { get("/") { call.respondText(blocking { release.join().let { "done" } }) } }
                }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            val at = InetSocketAddress("127.0.0.1", port)

            suspend fun connect() = ep.connect(at, ServerFixtures.clientTls(alpn = listOf("h3")))
            try {
                coroutineScope {
                    val healthy = connect()
                    val busy = connect()
                    val requests =
                        List(IO_THREADS) {
                            launch(Dispatchers.Default) { runCatching { busy.request(http3Request("GET", "server.test", "/")) } }
                        }
                    awaitAllBlocked()
                    repeat(3) { assertTrue(withTimeout(20.seconds) { healthy.quic.ping() }, "a PING was not acknowledged") }
                    val late = withTimeout(20.seconds) { connect() }
                    assertTrue(withTimeout(20.seconds) { late.quic.ping() })
                    assertTrue(healthy.closed.isActive)

                    // the engine's: EmbeddedServer.stopSuspend is Ktor's, and goes to a thread of Dispatchers.IO first
                    withTimeout(20.seconds) { server.engine.stopSuspend(500, 1_000) }
                    withTimeout(20.seconds) {
                        stopHeard.await()
                        for (c in listOf(healthy, busy, late)) {
                            c.goAwayReceived.first { it != null }
                            c.closed.await()
                        }
                        requests.forEach { it.join() }
                        awaitPortFree(port)
                    }
                    assertEquals(IO_THREADS, blocked.value, "the handlers still block")
                }
            } finally {
                over.complete()
                ep.close()
                server.stopSuspend(100, 2_000)
            }
        }

    /**
     * `EmbeddedServer.stop`, which Ktor's shutdown hook calls too, while handlers block every thread calls have: it reaches
     * the engine in spite of what Ktor does before that.
     */
    @Test fun embeddedServerStopsWhileEveryHandlerBlocks() = stopsWhileEveryHandlerBlocks { it.stop(GRACE, TIMEOUT) }

    /**
     * [stop], a stop with [GRACE] and [TIMEOUT] that blocks its thread, while handlers block every thread calls have: the
     * client gets GOAWAY and the end of its connection, the stop returns and new connections are refused, all while the
     * handlers still block. A stop that hangs ends with the handlers, which fails the test.
     */
    internal fun stopsWhileEveryHandlerBlocks(stop: (Server) -> Unit) =
        serverTest {
            val release = Job()
            val deadlines: KuicksilverApplicationEngine.Configuration.() -> Unit = {
                shutdownGracePeriod = GRACE
                shutdownTimeout = TIMEOUT
            }
            val (server, port) =
                h2TlsServer(deadlines) {
                    routing { get("/") { call.respondText(blockingCallThread { release.join().let { "done" } }) } }
                }
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            try {
                RawH2Client.connect(port).use { client ->
                    client.preface()
                    repeat(IO_THREADS) { client.headers(1 + 2 * it, RawH2Client.get()) }
                    awaitAllBlocked()
                    val stopped = CompletableDeferred<Unit>()
                    scope.launch {
                        withTimeoutOrNull(20.seconds) { stopped.await() } ?: over.complete()
                    }
                    scope.launch {
                        stop(server)
                        stopped.complete(Unit)
                    }
                    assertNotNull(client.await(20.seconds) { it.type == RawFrame.GOAWAY })
                    client.readToEnd(20.seconds)
                    withTimeout(20.seconds) {
                        stopped.await()
                        awaitRefused(port)
                    }
                    assertEquals(IO_THREADS, blocked.value, "the handlers still block")
                }
            } finally {
                over.complete()
                scope.cancel()
                server.stopSuspend(100, 2_000)
            }
        }

    /** Until nothing listens on the TCP [port] any more. */
    private suspend fun awaitRefused(port: Int) {
        val selector = engineSelector(Dispatchers.IO)
        try {
            while (true) {
                val refused = runCatching { connectTcp(selector, InetSocketAddress("127.0.0.1", port)).close() }.exceptionOrNull()
                if (refused is IOException) return
                refused?.let { throw it }
                yield()
            }
        } finally {
            selector.close()
        }
    }

    /** Until both a TCP listener and a UDP socket bind [port]. */
    private suspend fun awaitPortFree(port: Int) {
        val selector = engineSelector(Dispatchers.IO)
        try {
            while (true) {
                val udp = runCatching { DatagramIo.open(InetSocketAddress("127.0.0.1", port)) }.getOrNull()
                val tcp = runCatching { bindTcp(selector, "127.0.0.1", port) }.getOrNull()
                udp?.close()
                tcp?.close()
                if (udp != null && tcp != null) return
                yield()
            }
        } finally {
            selector.close()
        }
    }
}

/** The threads plain `Dispatchers.IO` has (a JVM on a host with more cores has as many as cores). */
private const val IO_THREADS = 64

/** The deadlines of a stop while handlers block, in milliseconds. */
private const val GRACE = 500L
private const val TIMEOUT = 1_500L
