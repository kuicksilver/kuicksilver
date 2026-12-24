// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.server.websocket.webSocketRaw
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.cancel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.WebSocketPongs
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.guardWebSocketInput
import io.kuicksilver.ktor.network.guardWebSocketOutput
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.tls.TlsConnection
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.testTimeSource
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * WebSockets still open when the server's grace period ends, over HTTP/1.1, HTTP/2 and HTTP/3: the client gets the server's
 * Close with 1001 (RFC 6455 section 7.4.1: "an endpoint is "going away", such as a server going down") and an end in order
 * (section 7.1.1), not a cut connection. The clients are bare: what they read is what the server sent.
 */
class ServerWebSocketStopTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A client's side of an open WebSocket: the server's frames as octets, whose end in order is the transport's. */
    private class Peer(
        val input: ByteReadChannel,
        val send: suspend (ByteArray) -> Unit,
    )

    private fun Application.routes() {
        install(WebSockets)
        routing {
            webSocket("/ws") { for (f in incoming) continue }
            webSocketRaw("/raw") { for (f in incoming) continue } // ends with its input, sends no Close of its own
            webSocketRaw("/deaf") { awaitCancellation() }
        }
    }

    private suspend fun h1(
        port: Int,
        path: String,
        block: suspend (Peer) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            coroutineScope {
                val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                currentCoroutineContext().job.invokeOnCompletion { socket.close() } // also when [block] fails
                val tls =
                    TlsConnection.client(
                        socket.openReadChannel(),
                        socket.openWriteChannel(autoFlush = true),
                        ServerFixtures.clientTls(),
                        coroutineContext,
                    )
                tls.output.writeStringUtf8(
                    "GET $path HTTP/1.1\r\nHost: server.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
                )
                tls.output.flush()
                assertTrue(tls.input.readLine(LineEnding.Lenient)!!.startsWith("HTTP/1.1 101"))
                while (tls.input.readLine(LineEnding.Lenient)!!.isNotEmpty()) continue
                block(
                    Peer(tls.input) {
                        tls.output.writeFully(it)
                        tls.output.flush()
                    },
                )
                runCatching { tls.close() }
                socket.close()
            }
        } finally {
            selector.close()
        }
    }

    private fun connectFields(path: String) =
        listOf(":method" to "CONNECT", ":protocol" to "websocket") + RawH2Client.get(path).drop(1) + ("sec-websocket-version" to "13")

    private suspend fun h2(
        port: Int,
        path: String,
        block: suspend (Peer) -> Unit,
    ) = RawH2Client.connect(port).use { raw ->
        raw.preface()
        raw.headers(1, connectFields(path), endStream = false)
        val data = ByteChannel()
        coroutineScope {
            val reader =
                launch {
                    while (true) {
                        val f = raw.await(within = 20.seconds) { it.stream == 1 && it.type != RawFrame.WINDOW_UPDATE }
                        if (f == null || f.type == RawFrame.RST_STREAM) {
                            data.cancel(IOException("no end of the stream: $f"))
                            break
                        }
                        if (f.type == RawFrame.DATA) {
                            // the test may be done with it
                            runCatching {
                                data.writeFully(f.payload)
                                data.flush()
                            }
                        }
                        if (f.endStream) {
                            data.flushAndClose()
                            break
                        }
                    }
                }
            block(Peer(data) { raw.data(1, it, endStream = false) })
            reader.cancel()
        }
    }

    private suspend fun h3(
        port: Int,
        path: String,
        block: suspend (Peer) -> Unit,
    ) {
        val ep = QuicEndpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            // bare QUIC: a Kuicksilver HTTP/3 client would close its connection at the stop's GOAWAY, idle as far as it knows
            val c =
                ep.connect(
                    InetSocketAddress("127.0.0.1", port),
                    QuicClientConfig.Builder(ServerFixtures.clientTls(alpn = listOf("h3"))).build(),
                )
            try {
                coroutineScope {
                    val control = c.openUni()
                    control.output.writeFully(byteArrayOf(0x00, 0x04, 0x00)) // control stream, empty SETTINGS
                    control.output.flush()
                    val st = rawExtendedConnect(c, "websocket", path, listOf("sec-websocket-version" to "13"))
                    val data = ByteChannel()
                    val reader =
                        launch {
                            val failure =
                                runCatching {
                                    val all = kotlinx.io.Buffer()
                                    val b = ByteArray(1024)
                                    while (true) {
                                        val n = st.input.readOrFail(b)
                                        if (n < 0) break
                                        all.write(b, 0, n)
                                        data.takeDataFrames(all)
                                    }
                                }.exceptionOrNull()
                            if (failure == null) data.flushAndClose() else data.cancel(failure)
                        }
                    block(
                        Peer(data) {
                            st.output.writeFully(byteArrayOf(0, it.size.toByte()) + it) // a DATA frame
                            st.output.flush()
                        },
                    )
                    reader.cancel()
                }
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    /** Hands on the payload of every whole DATA frame in [all]; other frames are dropped. */
    private suspend fun ByteChannel.takeDataFrames(all: kotlinx.io.Buffer) {
        while (all.size >= 2) {
            val long = all[1].toInt() and 0xc0 != 0 // the HEADERS' length may take two octets; no frame here takes more
            val head = if (long) 3 else 2
            if (all.size < head) return
            val length = if (long) ((all[1].toInt() and 0x3f) shl 8) or (all[2].toInt() and 0xff) else all[1].toInt()
            if (all.size < head + length) return
            val data = all[0] == 0.toByte()
            all.skip(head.toLong())
            val payload = ByteArray(length) { all.readByte() }
            if (!data) continue
            writeFully(payload)
            flush()
        }
    }

    /** One short frame of the server's (unmasked): its first octet and its payload. */
    private suspend fun frame(input: ByteReadChannel): Pair<Int, List<Int>> {
        val b0 = input.readByte().toInt() and 0xff
        val n = input.readByte().toInt()
        return b0 to input.readByteArray(n).map { it.toInt() and 0xff }
    }

    private val goingAway = 0x88 to listOf(0x03, 0xE9)

    /**
     * [block] on an open WebSocket on [path] over each protocol while its server stops with [grace] and [timeout]. The Close
     * goes 200 ms into the stop and the input ends halfway through the rest, so seconds are left for an end in order before
     * the cut. With [engineTimes] the Close goes when the engine has it go.
     */
    private fun atStop(
        path: String,
        grace: Long = 8_000,
        timeout: Long = 10_000,
        engineTimes: Boolean = false,
        block: suspend (String, Peer) -> Unit,
    ) = h3ServerTest {
        for (protocol in listOf("HTTP/1.1", "HTTP/2", "HTTP/3")) {
            val (server, port) = tlsServer { routes() }
            if (!engineTimes) server.engine.webSocketGoodbyeForTest = grace.milliseconds - 200.milliseconds
            var stopped = false
            val session: suspend (Peer) -> Unit = { peer ->
                // the session runs before the stop: the client's Ping is answered
                peer.send(byteArrayOf(0x89.toByte(), 0x80.toByte(), 0, 0, 0, 0))
                assertEquals(0x8A to emptyList(), withTimeout(10.seconds) { frame(peer.input) }, protocol)
                coroutineScope {
                    val stop = launch(Dispatchers.IO) { server.stopSuspend(grace, timeout) }
                    withTimeout(15.seconds) { block(protocol, peer) }
                    peer.input.cancel()
                    withTimeout(15.seconds) { stop.join() }
                    stopped = true
                }
            }
            try {
                when (protocol) {
                    "HTTP/1.1" -> h1(port, path, session)
                    "HTTP/2" -> h2(port, path, session)
                    else -> h3(port, path, session)
                }
            } finally {
                if (!stopped) server.stopSuspend(100, 500)
            }
        }
    }

    /** No more frames, and an end in order. */
    private suspend fun endsInOrder(
        protocol: String,
        input: ByteReadChannel,
    ) {
        assertEquals(0L, input.discard(), "$protocol: something followed the Close")
        assertEquals(null, input.closedCause, "$protocol: the end is not in order")
    }

    @Test fun aStopClosesAnOpenSessionWithGoingAway() =
        atStop("/ws") { protocol, peer ->
            assertEquals(goingAway, frame(peer.input), protocol)
            peer.send(byteArrayOf(0x88.toByte(), 0x82.toByte(), 0, 0, 0, 0, 0x03, 0xE9.toByte()))
            endsInOrder(protocol, peer.input) // the session's own answer to that Close is no second one
        }

    /**
     * `ApplicationEngine.stop()`'s defaults leave no time after the grace period: 500 ms both. Longer here, which leaves the
     * Close a second to arrive in before the cut, not 125 ms; [theCloseGoesOutWithinTheGracePeriod] has the defaults.
     */
    @Test fun aStopWithoutTimeAfterItsGracePeriodClosesTheSessionToo() =
        atStop("/ws", grace = 4_000, timeout = 4_000, engineTimes = true) { protocol, peer ->
            assertEquals(goingAway, frame(peer.input), protocol)
        }

    @Test fun negative_aClientThatNeverAnswersStillSeesAnEndInOrder() =
        atStop("/ws") { protocol, peer ->
            assertEquals(goingAway, frame(peer.input), protocol)
            endsInOrder(protocol, peer.input)
        }

    @Test fun aRawSessionIsClosedWithGoingAwayToo() =
        atStop("/raw") { protocol, peer ->
            assertEquals(goingAway, frame(peer.input), protocol)
            endsInOrder(protocol, peer.input)
        }

    /** A handler that takes no notice of its session's end is cut with its call; its client has the Close by then. */
    @Test fun negative_aHandlerThatNeverEndsDoesNotKeepTheStop() =
        atStop("/deaf", grace = 3_000, timeout = 5_000) { protocol, peer -> assertEquals(goingAway, frame(peer.input), protocol) }

    /** When the Close goes out and the input ends, in virtual time, for a session that opens [after] the stop was asked for. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    private suspend fun TestScope.timesOf(
        grace: Duration,
        after: Duration,
    ): Pair<Duration, Duration> {
        val stopping = CompletableDeferred(StopRequest(grace, testTimeSource))
        val start = testTimeSource.markNow()
        testScheduler.advanceTimeBy(after)
        val pongs = WebSocketPongs()
        val peer = ByteChannel()
        val wire = ByteChannel()
        guardWebSocketInput(peer, 0, untilClose = false, peerMasks = true, context = coroutineContext, pongs = pongs)
        val session = guardWebSocketOutput(wire, masking = false, pongs = pongs)
        val ended = CompletableDeferred<Duration>()
        val watch = releaseHeldEndOnStop(session, stopping, StandardTestDispatcher(testScheduler)) { ended.complete(start.elapsedNow()) }
        assertEquals(goingAway, frame(wire))
        val closed = start.elapsedNow()
        ended.await()
        watch!!.cancel()
        peer.flushAndClose()
        return closed to ended.await()
    }

    /** The grace period counts from the stop, also for a session that opened during it. */
    @Test fun theCloseIsTimedFromTheStop() =
        runTest {
            assertEquals(29.seconds to 29.5.seconds, timesOf(30.seconds, after = 0.seconds))
            assertEquals(29.seconds to 29.5.seconds, timesOf(30.seconds, after = 10.seconds))
            assertEquals(29.8.seconds to 30.3.seconds, timesOf(30.seconds, after = 29.8.seconds), "opened too late: at once")
            assertEquals(300.milliseconds to 350.milliseconds, timesOf(400.milliseconds, after = 0.seconds))
        }

    @Test fun theCloseGoesOutWithinTheGracePeriod() {
        assertEquals(125.milliseconds, webSocketGoodbye(500.milliseconds))
        assertEquals(1.seconds, webSocketGoodbye(30.seconds))
        assertEquals(0.seconds, webSocketGoodbye(0.seconds))
    }
}
