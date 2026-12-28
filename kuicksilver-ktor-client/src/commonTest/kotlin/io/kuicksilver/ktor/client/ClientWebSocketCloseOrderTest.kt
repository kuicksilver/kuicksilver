// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.get
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.CloseReason
import io.ktor.websocket.close
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.ktor.client.h1.EndBounds
import io.kuicksilver.ktor.client.h1.WebSocketTransportEnd
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The order in which a client WebSocket ends its transport (RFC 6455 sections 5.5.1 and 7.1.1; RFC 8441 section 5 and RFC
 * 9220 section 3 for HTTP/2 and HTTP/3): the property under test is that the client never closes its side of the
 * transport (TCP FIN, close_notify, END_STREAM, FIN) before the server closed its own, closes it after the server did,
 * within T2, and, against a server that never closes, closes it cleanly at T2 (a FIN, never a reset; a stream reset or
 * STOP_SENDING only one close wait after that). Every case runs with the client's Close first and with the server's.
 *
 * The servers record what reaches them as events in order; the engine's test hooks say when the client waits for the
 * server's close ("waiting"), and whether that close came ("server closed" / "server ended") or T2 passed ("T2").
 */
class ClientWebSocketCloseOrderTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What reached one side, in order. */
    private class Events {
        val all = MutableStateFlow(emptyList<String>())

        private val start =
            kotlin.time.TimeSource.Monotonic
                .markNow()
        val timed = MutableStateFlow(emptyList<String>())

        operator fun plusAssign(e: String) {
            note(e)
            all.update { it + e }
        }

        /** A detail for the failure message only (stream IDs, codes), with its time. */
        fun note(e: String) {
            timed.update { it + "$e@${start.elapsedNow().inWholeMilliseconds}" }
        }

        suspend fun await(e: String) = withTimeout(20.seconds) { all.first { e in it } }

        fun has(e: String) = e in all.value

        /**
         * A slow server: it holds its close for [SLOW_SERVER] after the client said it waits; nothing of the client's close
         * (an event starting with "client") may come meanwhile. Fails with what came.
         */
        suspend fun assertClientQuietWhileServerHolds() {
            val early = kotlinx.coroutines.withTimeoutOrNull(SLOW_SERVER) { all.first { l -> l.any { it.startsWith("client") } } }
            kotlin.test.assertNull(early, "the client closed its side before the server: ${timed.value}")
        }

        fun before(
            a: String,
            b: String,
        ): Boolean = all.value.indexOf(a).let { it >= 0 && it < all.value.indexOf(b) }
    }

    /** An HTTP/1.1 WebSocket connection as the raw server sees it: plaintext channels, its own close, its events. */
    private class RawConnection(
        val input: ByteReadChannel,
        val output: ByteWriteChannel,
        val events: Events,
        val watchEnd: () -> Unit,
        val close: suspend () -> Unit,
        /** Over TLS: the server's FIN without close_notify (a truncation); without TLS the same as [close]. */
        val closeTruncated: suspend () -> Unit = close,
        /**
         * Over TLS: the TLS session no longer reads (its input ended or failed); what the socket still brings is read and
         * dropped, so its end ("client FIN" or "client RST") is still seen. Without TLS nothing.
         */
        val stopFeeding: () -> Unit = {},
        /**
         * The server's channels are full and no one reads them, so its socket's read loop takes nothing more from the
         * kernel ([readLoopHeld]): over TLS the socket's channel and the copy the TLS session reads, whose pump is then
         * held on its own full input.
         */
        val readLoopHeld: () -> Boolean,
    )

    /**
     * A raw HTTP/1.1 WebSocket server (over TLS with [tls]): answers one handshake per connection with a 101 and hands the
     * connection to [serve]. Events: "client FIN" (the TCP stream ended), "client RST" (it failed), over TLS also "client
     * close_notify" (the TLS stream ended in order); "server close_notify" and "server FIN" when [RawConnection.close] runs.
     * Without TLS the client's FIN is only looked for once [RawConnection.watchEnd] was called (it reads to the end).
     */
    private suspend fun rawServer(
        tls: Boolean,
        serve: suspend CoroutineScope.(RawConnection) -> Unit,
        block: suspend (port: Int) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        try {
            coroutineScope {
                val server =
                    launch {
                        while (true) {
                            val socket = listener.accept()
                            launch {
                                val events = Events()
                                val socketIn = socket.openReadChannel()
                                val socketOut = socket.openWriteChannel(autoFlush = true)
                                val conn =
                                    if (!tls) {
                                        RawConnection(socketIn, socketOut, events, watchEnd = {
                                            launch {
                                                try {
                                                    socketIn.discard()
                                                    events += if (socketIn.closedCause == null) "client FIN" else "client RST"
                                                } catch (e: Throwable) {
                                                    events += "client RST"
                                                }
                                            }
                                        }, close = {
                                            events += "server FIN"
                                            socketOut.flushAndClose()
                                        }, readLoopHeld = { readLoopHeld(socketIn) })
                                    } else {
                                        // the TLS session reads a copy of the socket's input, so that its end is seen. Once
                                        // the session stopped reading ([RawConnection.stopFeeding]: a failed TLS write
                                        // fails its input too, and its reader no longer takes the copy) the rest is read
                                        // and dropped: a copy that waited on the full channel never saw the end
                                        val fed = ByteChannel()
                                        val stopped = CompletableDeferred<Unit>()
                                        launch {
                                            val buf = ByteArray(16_384)
                                            try {
                                                while (true) {
                                                    val n = socketIn.readAvailable(buf, 0, buf.size)
                                                    if (n < 0) break
                                                    if (!stopped.isCompleted) {
                                                        try {
                                                            fed.writeFully(buf, 0, n)
                                                            fed.flush()
                                                        } catch (e: kotlinx.io.IOException) {
                                                            if (!stopped.isCompleted) throw e // fed stopped by stopFeeding only
                                                        }
                                                    }
                                                }
                                                events += if (socketIn.closedCause == null) "client FIN" else "client RST"
                                                fed.flushAndClose()
                                            } catch (e: Throwable) {
                                                events += "client RST"
                                                fed.cancel(e)
                                            }
                                        }
                                        val session =
                                            TlsConnection.server(
                                                fed,
                                                socketOut,
                                                tlsConfig(TlsRole.Server) { identity = ClientFixtures.identity() },
                                                coroutineContext,
                                            )
                                        RawConnection(session.input, session.output, events, watchEnd = {
                                            launch {
                                                try {
                                                    session.input.discard()
                                                    if (session.input.closedCause == null) events += "client close_notify"
                                                } catch (_: Throwable) {
                                                    // the end without close_notify: "client FIN" or "client RST" says how
                                                }
                                            }
                                        }, close = {
                                            events += "server close_notify"
                                            launch {
                                                session.shutdown(drainTimeout = null, afterSent = {
                                                    events += "server FIN"
                                                    socketOut.flushAndClose()
                                                })
                                            }
                                        }, closeTruncated = {
                                            events += "server FIN"
                                            socketOut.flushAndClose()
                                        }, stopFeeding = {
                                            stopped.complete(Unit)
                                            fed.cancel(kotlinx.io.IOException("the TLS session stopped reading"))
                                        }, readLoopHeld = { readLoopHeld(fed) && readLoopHeld(socketIn) })
                                    }
                                conn.output.writeStringUtf8(switchingProtocols(conn.input.readWebSocketKey()))
                                conn.output.flush()
                                serve(conn)
                            }.invokeOnCompletion { socket.close() } // with its connection and everything it started
                        }
                    }
                try {
                    block((listener.localAddress as InetSocketAddress).port)
                } finally {
                    server.cancel()
                }
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    private suspend fun ok(r: io.kuicksilver.http2.runtime.H2ServerStream) {
        r.respond(200, listOf("content-type" to "text/plain"))
        r.sendBody(ByteReadChannel("h2".encodeToByteArray()))
    }

    private fun scheme(tls: Boolean) = if (tls) "wss" else "ws"

    private fun engine(c: HttpClient) = c.engine as KuicksilverEngine

    /** The client's side ends only after the server's: "client X" comes after "server X" in [events]. */
    private fun assertServerFirst(
        events: Events,
        tls: Boolean,
    ) {
        val e = events.all.value
        assertFalse(events.has("client RST"), "no reset: $e")
        assertTrue(events.before("server FIN", "client FIN"), "the server's FIN first: $e")
        if (tls) {
            assertTrue(events.before("server close_notify", "client close_notify"), "the server's close_notify first: $e")
        }
    }

    /**
     * The client closes (its Close first): the server answers with its Close and closes only once the client waits for
     * it ("waiting"); nothing of the client's close came before, and all of it comes after, long before T2 (60 s here).
     */
    private fun clientClosesH1(tls: Boolean) =
        clientTest {
            val conns = CompletableDeferred<RawConnection>()
            val hook = Events()
            rawServer(tls, serve = { conn ->
                conns.complete(conn)
                assertEquals("close 4000 client bye", readClientFrames(conn.input).last())
                conn.watchEnd()
                conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x0F, 0xA0.toByte())) // Close 4000
                conn.output.flush()
            }) { port ->
                testClient(block = { install(WebSockets) }).use { c ->
                    engine(c).h1.webSocketClosingForTest = { hook += it }
                    engine(c).h1.webSocketCloseWaitMillis = 60_000
                    val session = c.webSocketSession("${scheme(tls)}://127.0.0.1:$port/ws")
                    session.close(CloseReason(4000, "client bye"))
                    val conn = conns.await()
                    hook.await("waiting")
                    conn.events.assertClientQuietWhileServerHolds()
                    conn.close()
                    conn.events.await("client FIN")
                    if (tls) conn.events.await("client close_notify")
                    hook.await("server closed")
                    assertFalse(hook.has("T2"))
                    assertServerFirst(conn.events, tls)
                }
            }
        }

    /** The server closes (its Close first), the client's `webSocket { }` answers it: the same order, on the orderly path. */
    private fun serverClosesH1(
        tls: Boolean,
        trailing: Boolean = false,
        truncated: Boolean = false,
    ) = clientTest {
        val conns = CompletableDeferred<RawConnection>()
        val hook = Events()
        rawServer(tls, serve = { conn ->
            conns.complete(conn)
            conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x0F, 0xA1.toByte())) // Close 4001
            // a server that sends more after its Close (RFC 6455 section 5.5.1 forbids data frames): the client
            // reads and drops it (section 7.1.1: "discarding any trailing bytes")
            if (trailing) conn.output.writeFully(TRAILING)
            conn.output.flush()
            assertEquals("close 4001 ", readClientFrames(conn.input).last())
            conn.watchEnd()
        }) { port ->
            testClient(block = { install(WebSockets) }).use { c ->
                engine(c).h1.webSocketClosingForTest = { hook += it }
                engine(c).h1.webSocketCloseWaitMillis = 60_000
                withTimeout(20.seconds) { c.webSocket("${scheme(tls)}://127.0.0.1:$port/ws") { for (f in incoming) continue } }
                val conn = conns.await()
                hook.await("waiting")
                conn.events.assertClientQuietWhileServerHolds()
                if (truncated) conn.closeTruncated() else conn.close()
                conn.events.await("client FIN")
                // over TLS the client answers even a truncated end with close_notify: it closes its write side
                if (tls) conn.events.await("client close_notify")
                hook.await("server closed")
                if (!truncated) assertServerFirst(conn.events, tls)
                assertFalse(conn.events.has("client RST"), "${conn.events.all.value}")
            }
        }
    }

    /**
     * The client's wait for the server, which has [left] of [SILENT_CLOSE_WAIT] (nearly all of it), passes, and not 1 ms less;
     * [over] gets [event] then. Its bound is armed by then (the hook's "in T2"); that of the client's own Close may be a
     * moment longer and end first: what the wait has more than it passes as well. The bound of the whole end is far from that.
     */
    private suspend fun SteppedTestScope.aCloseWaitPasses(
        left: Duration,
        over: Events,
        event: String,
    ) {
        assertTrue(left > SILENT_CLOSE_WAIT.milliseconds / 2, "the wait has $left")
        val from = clock.time.markNow()
        val came = launch { over.await(event) }
        clock.advanceOverSeveral(left - 1.milliseconds)
        while (true) {
            val next = async { clock.awaitTimerWithin(SILENT_CLOSE_WAIT.milliseconds / 2) }
            select {
                came.onJoin { next.cancel() }
                next.onJoin {}
            }
            if (over.has(event) || came.isCompleted) break
            val more = next.await()
            clock.advanceOverSeveral(if (more > 1.milliseconds) more - 1.milliseconds else more)
        }
        val waited = from.elapsedNow()
        assertTrue(over.has(event), "no $event after $waited: ${over.timed.value}")
        assertTrue(waited >= left, "$event after $waited of $left")
    }

    /**
     * A server that answers the Close and then never closes: the client closes at T2 ([SILENT_CLOSE_WAIT] here), cleanly
     * (close_notify over TLS, then a FIN, no reset), whichever side closed first.
     */
    private fun silentServerH1(
        tls: Boolean,
        clientFirst: Boolean,
    ) = steppedTest {
        val conns = CompletableDeferred<RawConnection>()
        val hook = Events()
        rawServer(tls, serve = { conn ->
            conns.complete(conn)
            if (clientFirst) {
                readClientFrames(conn.input)
                conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                conn.output.flush()
            } else {
                conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                conn.output.flush()
                readClientFrames(conn.input)
            }
            conn.watchEnd()
        }) { port ->
            testClient(engine = { seamsForTest = seams }, block = { install(WebSockets) }).use { c ->
                engine(c).h1.webSocketClosingForTest = { hook += it }
                engine(c).h1.webSocketCloseWaitMillis = SILENT_CLOSE_WAIT
                val url = "${scheme(tls)}://127.0.0.1:$port/ws"
                // the session's end asks every few milliseconds whether the kernel took what was written
                val conn =
                    pollsPass {
                        if (clientFirst) {
                            c.webSocketSession(url).close(CloseReason(4000, "client bye"))
                        } else {
                            withTimeout(20.seconds) { c.webSocket(url) { for (f in incoming) continue } }
                        }
                        conns.await().also { hook.await("in T2") }
                    }
                aCloseWaitPasses(clock.awaitTimerWithin(SILENT_CLOSE_WAIT.milliseconds), hook, "T2") // the polls took some of it
                pollsPass { conn.events.await("client FIN") }
                val e = conn.events.all.value
                assertFalse(conn.events.has("client RST"), "a clean close at T2, not a reset: $e")
                // over TLS close_notify first (TCP delivers it before the FIN; the server's TLS reads it after its socket did)
                if (tls) conn.events.await("client close_notify")
                conn.close()
            }
        }
    }

    @Test fun clientClosesPlainServerClosesTcpFirst() = clientClosesH1(tls = false)

    @Test fun clientClosesTlsServerClosesFirst() = clientClosesH1(tls = true)

    @Test fun serverClosesPlainServerClosesTcpFirst() = serverClosesH1(tls = false)

    @Test fun serverClosesTlsServerClosesFirst() = serverClosesH1(tls = true)

    @Test fun negative_bytesAfterThePlainServersCloseAreDropped() = serverClosesH1(tls = false, trailing = true)

    @Test fun negative_bytesAfterTheTlsServersCloseAreDropped() = serverClosesH1(tls = true, trailing = true)

    /** A TLS server that ends with a FIN and no close_notify: the client still follows at once, cleanly, not at T2. */
    @Test fun negative_tlsServerFinWithoutCloseNotifyIsFollowedAtOnce() = serverClosesH1(tls = true, truncated = true)

    /**
     * The connection is closed (by the pool or the engine, `PooledConnection.close`) while it waits for a silent server's
     * close: the wait is aborted and the connection closes at once, with a FIN and no reset, its slot given back; before,
     * a close then did nothing and the connection lingered until T2 (60 s here).
     */
    @Test fun negative_aCloseOfTheConnectionAbortsTheWaitForTheServer() =
        clientTest {
            val conns = CompletableDeferred<RawConnection>()
            val handed = CompletableDeferred<io.kuicksilver.ktor.client.h1.H1Connection>()
            val hook = Events()
            rawServer(false, serve = { conn ->
                conns.complete(conn)
                readClientFrames(conn.input)
                conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                conn.output.flush()
                conn.watchEnd()
            }) { port ->
                testClient(block = { install(WebSockets) }).use { c ->
                    engine(c).h1.webSocketClosingForTest = { hook += it }
                    engine(c).h1.webSocketConnectionForTest = { handed.complete(it) }
                    engine(c).h1.webSocketCloseWaitMillis = 60_000
                    c.webSocketSession("ws://127.0.0.1:$port/ws").close(CloseReason(4000, "client bye"))
                    val conn = conns.await()
                    hook.await("waiting")
                    handed.await().close()
                    conn.events.await("client FIN")
                    assertFalse(hook.has("T2") || hook.has("server closed"), "${hook.timed.value}")
                    assertFalse(conn.events.has("client RST"), "${conn.events.timed.value}")
                    withTimeout(10.seconds) { while (engine(c).h1.pool.liveCount != 0) kotlinx.coroutines.yield() }
                    conn.close()
                }
            }
        }

    /**
     * Over TLS, as `ClientWebSocketCloseTest.negative_anUnwrittenCloseIsBoundedByTheCloseWait` without: a server that reads
     * nothing until the connection was released gets no Close once the close wait (200 ms) is over. How the connection ends
     * depends on whether its kernel still took what was encrypted by then, and close_notify behind it, within their bound
     * (`H1Connection.endCutWebSocket`): the socket buffers are the system's, and a slow host has not filled them in 200 ms.
     * If not, the TCP connection is reset (no close_notify, no FIN). If so, the frame is cut, then close_notify and a FIN
     * (RFC 9846 section 6.1), no reset. Before, the TLS session was dropped and the socket closed gracefully, which went on
     * sending the queued records for up to 3 s and then a FIN without close_notify: neither of the two. The kernel that is
     * full for certain: [negative_nothingQueuedOverTlsLeavesOnceTheCutConnectionIsGivenBack].
     */
    @Test fun negative_anUnwrittenCloseOverTlsIsBoundedByTheCloseWait() =
        clientTest(UNWRITTEN_CLOSE_TEST_TIMEOUT) {
            var ends = emptyList<String>()
            val read =
                unwrittenCloseAttempts { data, frames ->
                    val released = CompletableDeferred<Boolean>()
                    val result = CompletableDeferred<List<String>>()
                    var out = emptyList<String>()
                    val listener =
                        object : KuicksilverEventListener() {
                            override fun connectionReleased(
                                request: io.ktor.client.request.HttpRequestData,
                                protocol: io.ktor.http.HttpProtocolVersion,
                                kept: Boolean,
                            ) {
                                released.complete(kept)
                            }
                        }
                    rawServer(true, serve = { conn ->
                        released.await() // reads nothing before the client gave the connection up
                        val read = probing(conn.output) { readClientFrames(conn.input, it) }
                        // the probe's write can fail the TLS session (a reset connection) while the socket still holds what
                        // the client sent: the session reads no more, the rest of the socket is read and dropped
                        conn.stopFeeding()
                        // how the TCP connection under the TLS session ended
                        withTimeout(20.seconds) { conn.events.all.first { "client FIN" in it || "client RST" in it } }
                        ends = conn.events.all.value
                        result.complete(read)
                    }) { port ->
                        testClient(engine = { observability { eventListener = listener } }, block = { install(WebSockets) }).use { c ->
                            engine(c).h1.webSocketCloseWaitMillis = 200
                            coroutineScope {
                                val session = c.webSocketSession("wss://127.0.0.1:$port/ws")
                                repeat(frames) {
                                    session.outgoing.send(
                                        io.ktor.websocket.Frame
                                            .Binary(true, data),
                                    )
                                }
                                launch { session.close(CloseReason(4002, "client bye")) }
                                session.call.coroutineContext[kotlinx.coroutines.Job]!!.join()
                                assertEquals(false, withTimeout(10.seconds) { released.await() }, "released, not kept")
                            }
                            out = withTimeout(30.seconds) { result.await() }
                        }
                    }
                    out
                }
            // the stream without a Close ended in order ("cut", or "end" between two frames), which only close_notify makes:
            // without it the TLS stream fails ("reset")
            if (read.last() == "reset") {
                assertTrue("client RST" in ends && "client FIN" !in ends, "a reset only: $read $ends")
            } else {
                assertTrue("client FIN" in ends && "client RST" !in ends, "close_notify, then a FIN only: $read $ends")
            }
        }

    /**
     * Over TLS, as `ClientWebSocketCloseTest.negative_aCloseQueuedInFrontOfAFullKernelIsNotWritten`: the session's Close
     * waits in front of a kernel that takes nothing more (the server reads nothing) when the engine is closed. It has not
     * been written: the session keeps its close wait (T1, 3 s here), is cut at its end and the TCP connection reset (no
     * close_notify, no FIN). Over TLS, empty channels did not say the Close left. The TLS session's writer pump may hold
     * a piece it has read but not yet written as records, and the socket's writer a chunk the kernel has not taken.
     * The session's counts and the kernel's count say it now (`H1Connection.outputTakenFromNow`). A regression guard of
     * that path: on the JVM the window between the counts and the channels is too short to hit on purpose.
     */
    @Test fun negative_aCloseQueuedInFrontOfAFullKernelOverTlsIsNotWritten() =
        clientTest {
            val released = CompletableDeferred<Unit>()
            val result = CompletableDeferred<List<String>>()
            var ends = emptyList<String>()
            val handed = CompletableDeferred<io.kuicksilver.ktor.client.h1.H1Connection>()
            val closeWait = 3_000L
            val served = CompletableDeferred<RawConnection>()
            rawServer(true, serve = { conn ->
                served.complete(conn)
                released.await() // reads nothing before the engine's cleanup is over
                val read = probing(conn.output) { readClientFrames(conn.input, it) }
                // the Close read (the written path): the TLS stream is read to its end, so its close_notify is seen;
                // otherwise the TLS session reads nothing more
                val closed = read.lastOrNull()?.startsWith("close") == true
                if (closed) conn.watchEnd() else conn.stopFeeding()
                withTimeout(20.seconds) { conn.events.all.first { "client FIN" in it || "client RST" in it } }
                // the TLS session takes the close_notify from the copy after the socket's reader saw the FIN, or not at all
                if (closed) kotlinx.coroutines.withTimeoutOrNull(5.seconds) { conn.events.await("client close_notify") }
                ends = conn.events.all.value
                result.complete(read)
            }) { port ->
                val c = testClient(block = { install(WebSockets) })
                engine(c).h1.webSocketCloseWaitMillis = closeWait
                engine(c).h1.webSocketConnectionForTest = { handed.complete(it) }
                coroutineScope {
                    val session = c.webSocketSession("wss://127.0.0.1:$port/ws")
                    val lifetime = session.call.attributes[WebSocketLifetimeKey]
                    val conn = withTimeout(10.seconds) { handed.await() }
                    val frame = ByteArray(64 * 1024)
                    val raw = withTimeout(10.seconds) { served.await() }
                    val frames = fillUntilAFrameStaysQueued(session, conn, frame, raw.readLoopHeld)
                    val take = watchKernelTake(this, conn)
                    launch { session.close(CloseReason(4002, "client bye")) }
                    session.call.coroutineContext[kotlinx.coroutines.Job]!!.join()
                    c.close()
                    val endedEarly =
                        kotlinx.coroutines.withTimeoutOrNull((closeWait / 2).milliseconds) { engine(c).cleanup.join() } != null
                    withTimeout((closeWait + 10_000).milliseconds) { engine(c).cleanup.join() }
                    take.stop()
                    released.complete(Unit)
                    val read = withTimeout(30.seconds) { result.await() }
                    assertCloseOutcome(
                        "negative_aCloseQueuedInFrontOfAFullKernelOverTlsIsNotWritten",
                        take,
                        closeWait,
                        read,
                        lifetime.cutByCloseWait,
                        written = {
                            // the written path's transport ends in order: close_notify, then the FIN (the order of the
                            // stream itself: the events are seen by two readers), no reset
                            assertTrue(
                                "client close_notify" in ends && "client FIN" in ends && "client RST" !in ends,
                                "the written path ends in order (close_notify, then FIN, no RST): $ends",
                            )
                        },
                    ) {
                        assertTrue(lifetime.cutByCloseWait, "a Close queued in front of the kernel counted as written: $read")
                        assertEquals(false, endedEarly, "the engine's close cut short a writer that had not written its Close: $read")
                        assertTrue(read.dropLast(1).all { it == "binary ${frame.size}" }, "only whole frames before the end: $read")
                        assertTrue(read.size - 1 <= frames, "no more frames than were sent: $read")
                        assertEquals("reset", read.last(), "the TLS stream failed, it did not end: $read")
                        assertTrue("client RST" in ends && "client FIN" !in ends && "client close_notify" !in ends, "a reset only: $ends")
                    }
                }
            }
        }

    /**
     * The same queue in front of a full kernel, but the server reads on as the close wait cuts the session: what was
     * encrypted by then goes out whole, then close_notify and the FIN (RFC 9846 section 6.1), never a reset over it.
     */
    @Test fun negative_aSessionCutWithFramesQueuedOverTlsEndsWithCloseNotifyWhenTheServerReads() =
        cutWithFramesQueuedOverTls(readsAtTheCut = true) { frames, read, ends ->
            assertEquals(frames + "close 4002 client bye", read)
            assertTrue("client RST" !in ends && "client close_notify" in ends, "close_notify and a FIN: $ends")
        }

    /**
     * And a server that reads on only once the connection was given back: the kernel did not take the queue and the
     * close_notify behind it within their bound, so the connection was reset and nothing of them leaves any more, although
     * the socket's channel, with room left, had taken all of it.
     */
    @Test fun negative_nothingQueuedOverTlsLeavesOnceTheCutConnectionIsGivenBack() =
        cutWithFramesQueuedOverTls(readsAtTheCut = false) { frames, read, ends ->
            assertEquals("reset", read.last(), "the TLS stream failed, it did not end: $read")
            assertTrue(read.size - 1 < frames.size && read.dropLast(1).all { it == frames[0] }, "the queue left: $read")
            assertTrue("client RST" in ends && "client close_notify" !in ends, "a reset only: $ends")
        }

    /**
     * A session with whole frames and its Close queued in front of a full kernel, cut by its close wait; the server reads on
     * then ([readsAtTheCut]) or once the connection was released. [check] gets the frames sent, what the server read and how
     * the connection ended.
     */
    private fun cutWithFramesQueuedOverTls(
        readsAtTheCut: Boolean,
        check: (List<String>, List<String>, List<String>) -> Unit,
    ) = clientTest {
        val cut = CompletableDeferred<WebSocketTransportEnd>()
        val released = CompletableDeferred<Unit>()
        val handed = CompletableDeferred<io.kuicksilver.ktor.client.h1.H1Connection>()
        val served = CompletableDeferred<RawConnection>()
        val result = CompletableDeferred<Pair<List<String>, List<String>>>()
        val listener =
            object : KuicksilverEventListener() {
                override fun connectionReleased(
                    request: io.ktor.client.request.HttpRequestData,
                    protocol: io.ktor.http.HttpProtocolVersion,
                    kept: Boolean,
                ) {
                    released.complete(Unit)
                }
            }
        rawServer(true, serve = { conn ->
            served.complete(conn)
            if (readsAtTheCut) cut.await() else released.await()
            val read = if (readsAtTheCut) readClientFrames(conn.input) else probing(conn.output) { readClientFrames(conn.input, it) }
            val closed = read.last().startsWith("close")
            if (closed) conn.watchEnd() else conn.stopFeeding()
            withTimeout(20.seconds) { conn.events.all.first { "client FIN" in it || "client RST" in it } }
            // the TLS session takes the close_notify from the copy after the socket's reader saw the FIN, or not at all
            if (closed) kotlinx.coroutines.withTimeoutOrNull(5.seconds) { conn.events.await("client close_notify") }
            result.complete(read to conn.events.all.value)
        }) { port ->
            testClient(engine = { observability { eventListener = listener } }, block = { install(WebSockets) }).use { c ->
                engine(c).h1.webSocketCloseWaitMillis = 2_000
                engine(c).h1.webSocketConnectionForTest = { handed.complete(it) }
                engine(c).h1.webSocketEndForTest = { end, _ -> cut.complete(end) }
                coroutineScope {
                    val session = c.webSocketSession("wss://127.0.0.1:$port/ws")
                    val raw = withTimeout(10.seconds) { served.await() }
                    val conn = withTimeout(10.seconds) { handed.await() }
                    // a slow host's server gets the time to read; one that reads nothing meets the engine's own bound
                    if (readsAtTheCut) conn.endBoundsForTest = EndBounds(word = 30.seconds)
                    val frame = ByteArray(64 * 1024)
                    val frames = fillUntilAFrameStaysQueued(session, conn, frame, raw.readLoopHeld)
                    launch { session.close(CloseReason(4002, "client bye")) }
                    val (read, ends) = withTimeout(40.seconds) { result.await() }
                    if (cut.await() == WebSocketTransportEnd.Reset) {
                        check(List(frames) { "binary ${frame.size}" }, read, ends)
                    } else {
                        // the kernel took the queue within the close wait after all (KernelTake: Windows may): not this case
                        println("precondition not met, the session ended as ${cut.await()}: $read, $ends")
                    }
                }
            }
        }
    }

    /**
     * A session cancelled with its call before it queued its Close, its writer idle between frames with everything sent:
     * the session still closes with one Close frame, 1001 Going Away (RFC 6455 sections 7.1.7 and 7.3: an established
     * connection is closed with the closing handshake; section 7.4.1), and the connection is then closed cleanly (section
     * 7.1.1; over TLS close_notify, RFC 9846 section 6.1), not reset. The server reads whole frames, the Close, then the
     * end. Before, the session was cut without a Close, or (as Ktor's answer to the cancellation, about once in 400 runs
     * on a loaded host) sent a Close 1000.
     */
    @Test fun negative_anIdleCancelledPlainSessionClosesCleanly() = idleCancelledSessionClosesCleanly(tls = false)

    @Test fun negative_anIdleCancelledTlsSessionClosesCleanly() = idleCancelledSessionClosesCleanly(tls = true)

    private fun idleCancelledSessionClosesCleanly(tls: Boolean) =
        clientTest {
            val read = CompletableDeferred<List<String>>()
            val ended = CompletableDeferred<List<String>>()
            rawServer(tls, serve = { conn ->
                read.complete(readClientFrames(conn.input))
                conn.watchEnd()
                withTimeout(20.seconds) { conn.events.all.first { "client FIN" in it || "client RST" in it } }
                ended.complete(conn.events.all.value)
            }) { port ->
                testClient(block = { install(WebSockets) }).use { c ->
                    engine(c).h1.webSocketCloseWaitMillis = 200
                    val session = c.webSocketSession("${scheme(tls)}://127.0.0.1:$port/ws")
                    session.outgoing.send(
                        io.ktor.websocket.Frame
                            .Binary(true, ByteArray(10)),
                    )
                    session.call.coroutineContext[kotlinx.coroutines.Job]!!.cancel()
                    val frames = withTimeout(20.seconds) { read.await() }
                    assertTrue(
                        frames.dropLast(1).all { it == "binary 10" } && frames.last() == "close 1001 ",
                        "whole frames, then one Close 1001: $frames",
                    )
                    val events = withTimeout(20.seconds) { ended.await() }
                    assertFalse("client RST" in events, "a clean close, not a reset: $events")
                    if (tls) assertTrue("client close_notify" in events, "close_notify before the FIN: $events")
                }
            }
        }

    /**
     * Over TLS, a session whose Close went out (handed to the transport) and whose server never answers: after the close
     * wait the connection ends in order, close_notify then a FIN (RFC 9846 section 6.1: "Each party MUST send a
     * "close_notify" alert before closing its write side"), not a bare FIN or a reset. Before, the TLS session was dropped
     * and the socket closed under it.
     */
    @Test fun negative_aTlsSessionWhoseServerNeverAnswersEndsWithCloseNotify() =
        clientTest {
            val read = CompletableDeferred<List<String>>()
            val ended = CompletableDeferred<List<String>>()
            rawServer(true, serve = { conn ->
                read.complete(readClientFrames(conn.input)) // up to the client's Close; no answer
                conn.watchEnd()
                withTimeout(20.seconds) { conn.events.all.first { "client FIN" in it || "client RST" in it } }
                ended.complete(conn.events.all.value)
            }) { port ->
                testClient(block = { install(WebSockets) }).use { c ->
                    engine(c).h1.webSocketCloseWaitMillis = 200
                    c.webSocketSession("wss://127.0.0.1:$port/ws").close(CloseReason(4000, "client bye"))
                    assertEquals(listOf("close 4000 client bye"), withTimeout(20.seconds) { read.await() })
                    val events = withTimeout(20.seconds) { ended.await() }
                    assertTrue("client close_notify" in events && "client RST" !in events, "close_notify, no reset: $events")
                    assertTrue(events.indexOf("client close_notify") < events.indexOf("client FIN"), "close_notify first: $events")
                }
            }
        }

    @Test fun negative_silentPlainServerClientClosesCleanlyAtT2() = silentServerH1(tls = false, clientFirst = true)

    @Test fun negative_silentTlsServerClientClosesCleanlyAtT2() = silentServerH1(tls = true, clientFirst = true)

    @Test fun negative_silentPlainServerAfterItsCloseClientClosesCleanlyAtT2() = silentServerH1(tls = false, clientFirst = false)

    @Test fun negative_silentTlsServerAfterItsCloseClientClosesCleanlyAtT2() = silentServerH1(tls = true, clientFirst = false)

    // ---- HTTP/2 (RFC 8441 section 5: END_STREAM is the TCP FIN, RST_STREAM CANCEL the reset) ----

    /**
     * An HTTP/2 WebSocket: the server sends its Close first or answers the client's, and ends its side ([serverEnds]) only
     * once the client waits for it. Events: "client END_STREAM", "client RST <code>", "server END_STREAM".
     */
    private fun h2Close(
        clientFirst: Boolean,
        serverEnds: Boolean,
        trailing: Boolean = false,
    ) = if (serverEnds) clientTest { h2Exchange(clientFirst, null, trailing) } else steppedTest { h2Exchange(clientFirst, this, trailing) }

    /** [h2Close]'s; with [silent] the server never ends its side, and the client's waits run on that test's clock. */
    private suspend fun h2Exchange(
        clientFirst: Boolean,
        silent: SteppedTestScope?,
        trailing: Boolean,
    ) {
        val serverEnds = silent == null
        val events = Events()
        val hook = Events()
        val endServer = CompletableDeferred<Unit>()
        tlsH2WithSilentUdp(
            enableConnectProtocol = true,
            onRequest = { _, r ->
                if (r.method != "CONNECT") return@tlsH2WithSilentUdp ok(r)
                r.invokeOnFailure { events += "client RST ${(it as? Http2Exception.StreamReset)?.code}" }
                r.respond(200)
                val out = ByteChannel()
                val sender = launch { runCatching { r.sendBody(out, end = true) } }
                val close = byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte())
                if (clientFirst) {
                    readClientFrames(r.body)
                    out.writeFully(close)
                    if (trailing) out.writeFully(TRAILING)
                    out.flush()
                } else {
                    out.writeFully(close)
                    if (trailing) out.writeFully(TRAILING)
                    out.flush()
                    readClientFrames(r.body)
                }
                launch {
                    runCatching { r.body.discard() }
                    if (r.body.closedCause == null) events += "client END_STREAM"
                }
                endServer.await()
                events += "server END_STREAM"
                out.flushAndClose()
                sender.join()
                kotlinx.coroutines.awaitCancellation()
            },
        ) { port, _ ->
            testClient(engine = { seamsForTest = silent?.seams }, block = { install(WebSockets) }).use { c ->
                engine(c).h1.h2WebSocketClosingForTest = { hook += it }
                engine(c).h1.webSocketCloseWaitMillis = if (serverEnds) 60_000 else SILENT_CLOSE_WAIT
                c.get("https://127.0.0.1:$port/")
                val url = "wss://127.0.0.1:$port/ws"
                if (clientFirst) {
                    c.webSocketSession(url).close(CloseReason(4000, "client bye"))
                } else {
                    withTimeout(20.seconds) { c.webSocket(url) { for (f in incoming) continue } }
                }
                hook.await("waiting")
                if (silent == null) {
                    events.assertClientQuietWhileServerHolds()
                    endServer.complete(Unit)
                    events.await("client END_STREAM")
                    hook.await("server ended")
                    assertTrue(events.before("server END_STREAM", "client END_STREAM"), "${events.timed.value}")
                    // the stream is over both ways: released without RST_STREAM. A request after the release goes on
                    // the same connection, behind any RST_STREAM the release would have sent
                    awaitH2StreamsReleased(engine(c))
                    c.get("https://127.0.0.1:$port/")
                    assertFalse(events.all.value.any { it.startsWith("client RST") }, "${events.timed.value}")
                } else {
                    // T2: END_STREAM first, the reset (CANCEL) only one close wait later
                    val wait = SILENT_CLOSE_WAIT.milliseconds
                    hook.await("in T2")
                    silent.clock.awaitTimer(wait)
                    silent.aCloseWaitPasses(wait, hook, "T2")
                    events.await("client END_STREAM")
                    hook.await("in the last wait")
                    silent.clock.awaitTimer(wait, count = 2) // and what is left of the end handlers\' two close waits
                    silent.aCloseWaitPasses(wait, events, "client RST ${Http2ErrorCode.CANCEL}")
                    assertTrue(events.before("client END_STREAM", "client RST ${Http2ErrorCode.CANCEL}"), "${events.timed.value}")
                    endServer.complete(Unit)
                }
            }
        }
    }

    private suspend fun awaitH2StreamsReleased(e: KuicksilverEngine) {
        withTimeout(10.seconds) { while (e.h1.h2.streamCount != 0) kotlinx.coroutines.yield() }
    }

    @Test fun h2ClientClosesServerEndsStreamFirst() = h2Close(clientFirst = true, serverEnds = true)

    @Test fun h2ServerClosesServerEndsStreamFirst() = h2Close(clientFirst = false, serverEnds = true)

    @Test fun negative_h2BytesAfterTheServersCloseAreDropped() = h2Close(clientFirst = false, serverEnds = true, trailing = true)

    @Test fun negative_h2SilentServerGetsEndStreamAtT2AndCancelLater() = h2Close(clientFirst = true, serverEnds = false)

    @Test fun negative_h2SilentServerAfterItsCloseGetsEndStreamAtT2AndCancelLater() = h2Close(clientFirst = false, serverEnds = false)

    // ---- HTTP/3 (RFC 9220 section 3: the FIN is the TCP FIN, H3_REQUEST_CANCELLED the reset) ----

    /**
     * The client's qlog: "client STOP_SENDING" and "client RESET_STREAM" for every such frame it sends on a bidirectional
     * stream of its own (the WebSocket's CONNECT stream, the only request here). Those on unidirectional streams are noted
     * only: the server stops the client's GREASE stream (RFC 9114 section 6.2: H3_STREAM_CREATION_ERROR) and the client
     * answers with RESET_STREAM (RFC 9000 section 3.5) when that stream was not acknowledged yet, which has nothing to do
     * with the WebSocket (found under load: stream 14, code 0x103).
     */
    private class FramesSent(
        val events: Events,
    ) : QlogSink {
        override fun open(
            odcidHex: String,
            role: TlsRole,
        ): QlogTrace =
            object : QlogTrace {
                override fun write(record: String) {
                    if ("packet_sent" !in record) return
                    // every reset or stop with its stream and code (qlog names them), for the failure message
                    for (m in RESET_OR_STOP.findAll(record)) {
                        val (type, stream, code) = m.destructured
                        events.note("client $type stream $stream code $code")
                        // client-initiated bidirectional: stream ID 0 modulo 4 (RFC 9000 section 2.1)
                        if (stream.toLong() % 4 != 0L) continue
                        when (type) {
                            "stop_sending" -> events += "client STOP_SENDING"
                            "reset_stream", "reset_stream_at" -> events += "client RESET_STREAM"
                        }
                    }
                }

                override fun close() {}
            }
    }

    /**
     * An HTTP/3 WebSocket: the same as [h2Close] with FIN. With [serverStops] the server sends STOP_SENDING while the
     * client holds its FIN: the client answers with RESET_STREAM (RFC 9000 section 3.5) and never stops the server.
     */
    private fun h3Close(
        clientFirst: Boolean,
        serverEnds: Boolean,
        serverStops: Boolean = false,
        trailing: Boolean = false,
        serverResets: Boolean = false,
    ) = if (serverEnds) {
        h3Test { h3Exchange(clientFirst, null, serverStops, trailing, serverResets) }
    } else if (!quicServerExpected) {
        skipTest("no QUIC server is declared for this platform (quicServerExpected)")
    } else {
        steppedTest { h3Exchange(clientFirst, this) }
    }

    /** [h3Close]'s; with [silent] the server never ends its side, and the client's waits run on that test's clock. */
    private suspend fun h3Exchange(
        clientFirst: Boolean,
        silent: SteppedTestScope?,
        serverStops: Boolean = false,
        trailing: Boolean = false,
        serverResets: Boolean = false,
    ) {
        val serverEnds = silent == null
        val events = Events()
        val hook = Events()
        val endServer = CompletableDeferred<Unit>()
        val ep =
            Http3Endpoint.bind(
                InetSocketAddress("127.0.0.1", 0),
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        server =
                            QuicServerConfig
                                .Builder(
                                    tlsConfig(TlsRole.Server) {
                                        alpn = listOf("h3")
                                        identity = ClientFixtures.identity()
                                    },
                                ).build()
                    }.build(),
                // GREASE on both sides (the default): the uni streams it adds are stopped and reset beside the WebSocket
                io.kuicksilver.http3.http3Settings { enableConnectProtocol = true },
            )
        coroutineScope {
            val served =
                launch {
                    val conn = ep.accept()
                    val s = conn.acceptRequest().acceptConnect()
                    events.note("server WebSocket stream ${s.streamId}")
                    val close = byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte())
                    if (clientFirst) {
                        readClientFrames(s.input)
                        s.output.writeFully(close)
                        if (trailing) s.output.writeFully(TRAILING)
                        s.output.flush()
                    } else {
                        s.output.writeFully(close)
                        if (trailing) s.output.writeFully(TRAILING)
                        s.output.flush()
                        readClientFrames(s.input)
                    }
                    launch {
                        runCatching { s.input.discard() }
                        events += if (s.input.closedCause == null) "client FIN" else "client reset"
                    }
                    endServer.await()
                    if (serverResets) {
                        events += "server RESET_STREAM"
                        s.reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                        kotlinx.coroutines.awaitCancellation()
                    }
                    if (serverStops) {
                        events += "server STOP_SENDING"
                        s.stopSending(io.kuicksilver.http3.Http3ErrorCode.NO_ERROR)
                    }
                    events += "server FIN"
                    runCatching { s.output.flushAndClose() }
                    kotlinx.coroutines.awaitCancellation()
                }
            try {
                testClient(
                    Http3Discovery.H3Only,
                    engine = {
                        seamsForTest = silent?.seams
                        observability { qlog = FramesSent(events) }
                    },
                    block = { install(WebSockets) },
                ).use { c ->
                    engine(c).h3.webSocketClosingForTest = {
                        hook += it
                        events.note("hook $it")
                    }
                    engine(c).h3.webSocketCloseWaitMillis = if (serverEnds) 60_000 else SILENT_CLOSE_WAIT
                    val url = "wss://127.0.0.1:${ep.localAddress.port}/ws"
                    if (clientFirst) {
                        c.webSocketSession(url).close(CloseReason(4000, "client bye"))
                    } else {
                        withTimeout(20.seconds) { c.webSocket(url) { for (f in incoming) continue } }
                    }
                    hook.await("waiting")
                    when {
                        serverResets -> {
                            events.assertClientQuietWhileServerHolds()
                            endServer.complete(Unit)
                            // an abort is answered with an abort: RESET_STREAM, no FIN (RFC 9220 section 3)
                            events.await("client RESET_STREAM")
                            events.await("client reset")
                            hook.await("server reset")
                            assertFalse(events.has("client FIN"), "${events.timed.value}")
                        }

                        serverStops -> {
                            events.assertClientQuietWhileServerHolds()
                            endServer.complete(Unit)
                            events.await("client RESET_STREAM")
                            events.await("client reset")
                            hook.await("server ended")
                            assertFalse(events.has("client STOP_SENDING"), "${events.timed.value}")
                        }

                        serverEnds -> {
                            events.assertClientQuietWhileServerHolds()
                            endServer.complete(Unit)
                            events.await("client FIN")
                            hook.await("server ended")
                            assertTrue(events.before("server FIN", "client FIN"), "${events.timed.value}")
                            // the stream's end is over before the pool lets the connection go: no frame of an abort
                            assertFalse(events.has("client STOP_SENDING") || events.has("client RESET_STREAM"), "${events.timed.value}")
                        }

                        else -> {
                            val wait = SILENT_CLOSE_WAIT.milliseconds
                            hook.await("in T2")
                            silent.clock.awaitTimer(wait)
                            silent.aCloseWaitPasses(wait, hook, "T2")
                            events.await("client FIN")
                            hook.await("in the last wait") // the bound of the FIN's own way out is as long
                            silent.clock.awaitTimer(wait, count = 2) // and what is left of the end handlers\' two close waits
                            silent.aCloseWaitPasses(wait, events, "client STOP_SENDING")
                            assertTrue(events.before("client FIN", "client STOP_SENDING"), "${events.timed.value} ${hook.timed.value}")
                            assertFalse(events.has("client RESET_STREAM"), "${events.timed.value}")
                            endServer.complete(Unit)
                        }
                    }
                }
            } finally {
                served.cancel()
                ep.close()
            }
        }
    }

    @Test fun h3ClientClosesServerFinFirst() = h3Close(clientFirst = true, serverEnds = true)

    @Test fun h3ServerClosesServerFinFirst() = h3Close(clientFirst = false, serverEnds = true)

    @Test fun negative_h3BytesAfterTheServersCloseAreDropped() = h3Close(clientFirst = false, serverEnds = true, trailing = true)

    @Test fun negative_h3ServerResetWhileTheFinIsHeldIsAnsweredWithReset() =
        h3Close(
            clientFirst = false,
            serverEnds = true,
            serverResets = true,
        )

    @Test fun negative_h3SilentServerGetsFinAtT2AndStopSendingLater() = h3Close(clientFirst = true, serverEnds = false)

    @Test fun negative_h3SilentServerAfterItsCloseGetsFinAtT2AndStopSendingLater() = h3Close(clientFirst = false, serverEnds = false)

    @Test fun negative_h3ServerStopSendingWhileTheFinIsHeldIsAnsweredWithReset() =
        h3Close(clientFirst = true, serverEnds = true, serverStops = true)

    /*
     * The server's end read as T2 fires (the timeout lands on another thread after the wait for it returned, before the
     * timeout's scope completed) is the server's end, not T2: a hook that runs once the end was read returns only after
     * T2 cancelled the wait. A run whose end did not come before T2 (a cold or loaded JVM) does not reach the race and is
     * repeated with T2 doubled; only a run that reached it is judged. JVM only: the hook holds a thread while the timeout
     * fires on another.
     */

    /** Holds the thread of a wait for the server's end until its deadline cancelled the wait; [reached] says it got there. */
    private suspend fun holdUntilCancelled(reached: BooleanArray) {
        kotlinx.coroutines.yield() // returns through a resumption, as the wait does; throws once the deadline fired
        reached[0] = true
        val job = kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]!!
        val giveUp =
            kotlin.time.TimeSource.Monotonic
                .markNow() + 30.seconds
        while (!job.isCancelled && giveUp.hasNotPassedNow()) {
            // the deadline fires on another thread meanwhile
        }
    }

    /** The closing hook's events up to the end of T2 are "waiting" and "in T2" (its bound is armed). */
    private fun endsT2(event: String) = event != "waiting" && event != "in T2"

    /** Runs [attempt] with T2 doubling until a run reaches the race, then expects [expected] from the closing hook. */
    private fun raceAtT2(
        expected: String,
        attempt: suspend (closeWait: Long, reached: BooleanArray) -> String,
    ) = clientTest {
        if (io.kuicksilver.ktor.client.contract.contractPlatform != "jvm") return@clientTest
        var closeWait = 1_000L
        repeat(4) {
            val reached = BooleanArray(1)
            val outcome = attempt(closeWait, reached)
            if (reached[0]) {
                assertEquals(expected, outcome, "the server's end read as T2 fired")
                return@clientTest
            }
            closeWait *= 2
        }
        kotlin.test.fail("no run reached the race")
    }

    /** HTTP/1.1: the server's FIN read as T2 fires is "server closed" (over TLS its FIN is then read after close_notify). */
    @Test fun negative_aServerCloseReadAsT2FiresIsTheServersClose() =
        raceAtT2("server closed") { closeWait, reached ->
            val hook = Events()
            var outcome = ""
            rawServer(false, serve = { conn ->
                readClientFrames(conn.input)
                conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                conn.output.flush()
                conn.watchEnd()
                hook.await("waiting")
                conn.close()
            }) { port ->
                testClient(block = { install(WebSockets) }).use { c ->
                    engine(c).h1.webSocketClosingForTest = { hook += it }
                    engine(c).h1.webSocketServerEndForTest = { holdUntilCancelled(reached) }
                    engine(c).h1.webSocketCloseWaitMillis = closeWait
                    c.webSocketSession("ws://127.0.0.1:$port/ws").close(CloseReason(4000, "client bye"))
                    outcome = withTimeout(30.seconds) { hook.all.first { l -> l.any(::endsT2) } }.first(::endsT2)
                }
            }
            outcome
        }

    /** HTTP/2: the server's END_STREAM read as T2 fires is "server ended". */
    @Test fun negative_anH2ServerEndReadAsT2FiresIsTheServersEnd() =
        raceAtT2("server ended") { closeWait, reached ->
            val hook = Events()
            var outcome = ""
            tlsH2WithSilentUdp(
                enableConnectProtocol = true,
                onRequest = { _, r ->
                    if (r.method != "CONNECT") return@tlsH2WithSilentUdp ok(r)
                    r.respond(200)
                    val out = ByteChannel()
                    val sender = launch { runCatching { r.sendBody(out, end = true) } }
                    readClientFrames(r.body)
                    out.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                    out.flush()
                    hook.await("waiting")
                    out.flushAndClose()
                    sender.join()
                    kotlinx.coroutines.awaitCancellation()
                },
            ) { port, _ ->
                testClient(block = { install(WebSockets) }).use { c ->
                    engine(c).h1.h2WebSocketClosingForTest = { hook += it }
                    engine(c).h1.h2WebSocketServerEndForTest = { holdUntilCancelled(reached) }
                    engine(c).h1.webSocketCloseWaitMillis = closeWait
                    c.get("https://127.0.0.1:$port/")
                    c.webSocketSession("wss://127.0.0.1:$port/ws").close(CloseReason(4000, "client bye"))
                    outcome = withTimeout(30.seconds) { hook.all.first { l -> l.any(::endsT2) } }.first(::endsT2)
                }
            }
            outcome
        }

    /**
     * HTTP/3: the server's reset read as T2 fires is "server reset", answered with RESET_STREAM (RFC 9220 section 3: "RST
     * exceptions are represented with a stream error ... of type H3_REQUEST_CANCELLED"), not taken for T2 and answered
     * with a FIN.
     */
    @Test fun negative_anH3ServerResetReadAsT2FiresIsAnsweredWithReset() =
        raceAtT2("server reset") { closeWait, reached ->
            if (!quicServerExpected) return@raceAtT2 "server reset".also { reached[0] = true }
            val hook = Events()
            val ep =
                Http3Endpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf("h3")
                                            identity = ClientFixtures.identity()
                                        },
                                    ).build()
                        }.build(),
                    io.kuicksilver.http3.http3Settings { enableConnectProtocol = true },
                )
            try {
                coroutineScope {
                    val served =
                        launch {
                            val s = ep.accept().acceptRequest().acceptConnect()
                            readClientFrames(s.input)
                            s.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                            s.output.flush()
                            hook.await("waiting")
                            s.reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)
                            kotlinx.coroutines.awaitCancellation()
                        }
                    try {
                        testClient(Http3Discovery.H3Only, block = { install(WebSockets) }).use { c ->
                            engine(c).h3.webSocketClosingForTest = { hook += it }
                            engine(c).h3.webSocketServerEndForTest = { holdUntilCancelled(reached) }
                            engine(c).h3.webSocketCloseWaitMillis = closeWait
                            c.webSocketSession("wss://127.0.0.1:${ep.localAddress.port}/ws").close(CloseReason(4000, "client bye"))
                            withTimeout(30.seconds) { hook.all.first { l -> l.any(::endsT2) } }.first(::endsT2)
                        }
                    } finally {
                        served.cancel()
                    }
                }
            } finally {
                ep.close()
            }
        }

    // ---- the engine's close (client.close()) ends the waits for the server (WebSocketLifetime.hurry) ----

    /**
     * `client.close()` while a session waits for a server that never answers: in T1 ([answers] false: the server read the
     * Close and sends nothing) or in T2 (it answered with its Close and keeps the connection). While the client is open the
     * client waits (60 s here); its close ends the wait (in T1 after the grace for the server to read the Close), and the
     * connection still ends cleanly: close_notify over TLS, a FIN, no reset before that clean end (RFC 6455 section 5.5.1:
     * the client "MAY close the connection at any time after sending and receiving a Close message"; sections 7.1.1 and
     * 7.1.4: in the abnormal case it may initiate the TCP close). The engine's cleanup is over long before the close wait. Before, `client.close()` waited the close wait out (the leak sentinel saw 4990 ms
     * against Ktor's Netty server). With [slowHeldEnd] the held end's in-order end runs it first
     * ([WebSocketSessions.heldEndForTest]), as a slow host's TLS end takes its time, and must be given that time.
     */
    private fun engineCloseH1(
        tls: Boolean,
        answers: Boolean,
        slowHeldEnd: (suspend () -> Unit)? = null,
        /** [slowHeldEnd] never ends by itself: the engine must cut it, at a bound that is not far above the grace. */
        cut: Boolean = false,
    ) = clientTest {
        val conns = CompletableDeferred<RawConnection>()
        val frames = CompletableDeferred<List<String>>()
        val hook = Events()
        rawServer(tls, serve = { conn ->
            conns.complete(conn)
            frames.complete(readClientFrames(conn.input))
            if (answers) {
                conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                conn.output.flush()
            }
            conn.watchEnd()
        }) { port ->
            val c = testClient(block = { install(WebSockets) })
            try {
                val e = engine(c)
                e.h1.webSocketClosingForTest = { hook += it }
                e.h1.webSocketCloseWaitMillis = 60_000
                e.webSockets.hurryGraceMillis = 200 // a silent server: the grace is waited out, shortened here
                val slowEnded = CompletableDeferred<Unit>()
                // the bound the in-order end was given, and how long the slow end ran before that bound cut it, if it did
                val heldBound = CompletableDeferred<Long>()
                val heldCutAfter = CompletableDeferred<kotlin.time.Duration>()
                if (slowHeldEnd != null) {
                    e.webSockets.heldEndForTest = { bound ->
                        heldBound.complete(bound)
                        val started =
                            kotlin.time.TimeSource.Monotonic
                                .markNow()
                        try {
                            slowHeldEnd()
                            slowEnded.complete(Unit)
                        } catch (c: kotlinx.coroutines.CancellationException) {
                            heldCutAfter.complete(started.elapsedNow())
                            throw c
                        }
                    }
                }
                c.webSocketSession("${scheme(tls)}://127.0.0.1:$port/ws").close(CloseReason(4000, "client bye"))
                val conn = conns.await()
                assertEquals("close 4000 client bye", withTimeout(20.seconds) { frames.await() }.last())
                if (answers) hook.await("waiting")
                // the client is open: it waits for the server
                conn.events.assertClientQuietWhileServerHolds()
                assertEquals(1, e.webSockets.size, "the session is still waiting")
                c.close()
                withTimeout(ENGINE_CLOSE_BOUND) { e.cleanup.join() }
                conn.events.await("client FIN")
                if (tls) conn.events.await("client close_notify")
                hook.await("engine closed")
                assertFalse(hook.has("T2"), "${hook.timed.value}")
                assertFalse(conn.events.has("client RST"), "a clean close, not a reset: ${conn.events.timed.value}")
                // the held end's in-order end had its time (at least the grace), not what was left of a used-up bound.
                // Asserted on the bound itself and on when it cut the end, not on the wall clock: a host that stalls the
                // 50 ms end past the grace (a loaded CI runner) cuts it at its bound, which is the engine's right
                if (slowHeldEnd != null) {
                    assertTrue(
                        heldBound.isCompleted,
                        "the held end's in-order end never ran (no bound left, or the held end was over before)",
                    )
                    val bound = heldBound.await()
                    assertTrue(bound >= e.webSockets.hurryGraceMillis, "the held end's in-order end got $bound ms, less than the grace")
                    if (cut) {
                        assertFalse(slowEnded.isCompleted, "an end that never ends was cut")
                        val most = 2 * e.webSockets.hurryGraceMillis
                        assertTrue(bound <= most, "the held end's in-order end got $bound ms")
                    }
                    if (!slowEnded.isCompleted) {
                        // the end was cut: by its bound (a stalled host) or by something else
                        assertTrue(heldCutAfter.isCompleted, "the held end's in-order end neither ended nor was cut")
                        val cutAfter = heldCutAfter.await()
                        // a cut before three quarters of the bound fails (150 ms of the test's 200 ms grace): an early cut
                        // that size is the engine's, a preemption that size between the bound's start and the hook's is not
                        assertTrue(
                            cutAfter >= (bound - bound / BOUND_START_SLACK_DIVISOR).milliseconds,
                            "the held end's in-order end was cut short: after $cutAfter of its $bound ms",
                        )
                    }
                }
                assertEquals(0, e.webSockets.size)
            } finally {
                c.close()
            }
        }
    }

    @Test fun negative_engineCloseEndsT1AgainstASilentPlainServer() = engineCloseH1(tls = false, answers = false)

    @Test fun negative_engineCloseEndsT1AgainstASilentTlsServer() = engineCloseH1(tls = true, answers = false)

    /**
     * The API 35 emulator timed out waiting for the client's FIN here: against a silent server the held end for Pongs
     * uses the whole shared bound, so its in-order end (the waiting Pongs, close_notify, the FIN) got what was left, none,
     * and the transport's end was decided with its last bytes still in front of the socket on a slow host (a reset, not
     * a FIN). It gets at least the grace now, as the session's own end does (WebSocketLifetime.ownEndBoundMillis).
     */
    @Test fun negative_engineCloseEndsT1CleanlyWhenTheHeldEndIsSlow() =
        engineCloseH1(tls = true, answers = false, slowHeldEnd = { kotlinx.coroutines.delay(50) }) // a 50 ms end

    /**
     * A held end whose in-order end takes longer than the grace: the stall is in the engine's wait for that end (the hook
     * holds it for good), not in the transport, whose end the release already started and which takes it at once. The engine
     * cuts the wait at its bound, not before, and the transport still ends cleanly. A transport that is itself still
     * writing when the bound cuts the wait (abandonWebSocketOutputHold, then the engine's reset) is not exercised here.
     */
    @Test fun negative_engineCloseCutsAHeldEndSlowerThanTheGraceAtItsBound() =
        engineCloseH1(tls = true, answers = false, slowHeldEnd = { kotlinx.coroutines.awaitCancellation() }, cut = true)

    @Test fun negative_engineCloseEndsT2AgainstAPlainServerThatKeepsTheConnection() = engineCloseH1(tls = false, answers = true)

    @Test fun negative_engineCloseEndsT2AgainstATlsServerThatKeepsTheConnection() = engineCloseH1(tls = true, answers = true)

    /**
     * Several sessions of one client: one in T1 (its server silent), one in T2 (its server answered and keeps the
     * connection), and one still open. Ktor closes the engine only once the client's open work is done: with the open
     * session (`webSocketSession()` runs it under the client) `client.close()` does not reach the engine, and the other two
     * still wait for their servers. Once the application closes the open one, against a silent server too, the engine is
     * closed and none of the three waits any more: each writes its Close and ends cleanly, and the cleanup is over at once.
     */
    @Test fun negative_engineCloseEndsEveryWaitingSession() =
        clientTest {
            val tls = true
            val conns =
                kotlinx.coroutines.channels.Channel<Pair<RawConnection, List<String>>>(
                    kotlinx.coroutines.channels.Channel.UNLIMITED,
                )
            val opened = kotlinx.coroutines.channels.Channel<RawConnection>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val accepted =
                kotlin.concurrent.atomics
                    .AtomicInt(0)
            val hook = Events()
            rawServer(tls, serve = { conn ->
                val i = accepted.fetchAndAdd(1)
                opened.send(conn)
                val frames = readClientFrames(conn.input)
                if (i == 1) {
                    conn.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                    conn.output.flush()
                }
                conn.watchEnd()
                conns.send(conn to frames)
            }) { port ->
                val c = testClient(block = { install(WebSockets) })
                try {
                    val e = engine(c)
                    e.h1.webSocketClosingForTest = { hook += it }
                    e.h1.webSocketCloseWaitMillis = 60_000
                    e.webSockets.hurryGraceMillis = 200 // a silent server: the grace is waited out, shortened here
                    val url = "${scheme(tls)}://127.0.0.1:$port/ws"
                    c.webSocketSession(url).close(CloseReason(4000, "t1"))
                    val (t1, t1Frames) = withTimeout(20.seconds) { conns.receive() }
                    c.webSocketSession(url).close(CloseReason(4001, "t2"))
                    val (t2, t2Frames) = withTimeout(20.seconds) { conns.receive() }
                    hook.await("waiting")
                    val open = c.webSocketSession(url)
                    open.outgoing.send(
                        io.ktor.websocket.Frame
                            .Text("still open"),
                    )
                    repeat(2) { withTimeout(20.seconds) { opened.receive() } } // the connections of t1 and t2
                    val late = withTimeout(20.seconds) { opened.receive() }
                    assertEquals(3, e.webSockets.size)
                    c.close()
                    // the open session keeps the engine open: the others still wait for their servers
                    t1.events.assertClientQuietWhileServerHolds()
                    t2.events.assertClientQuietWhileServerHolds()
                    assertFalse(e.cleanup.isCompleted)
                    open.close(CloseReason(4002, "after close()"))
                    val (lateConn, lateFrames) = withTimeout(20.seconds) { conns.receive() }
                    assertTrue(lateConn === late)
                    withTimeout(ENGINE_CLOSE_BOUND) { e.cleanup.join() }
                    for (conn in listOf(t1, t2, late)) {
                        conn.events.await("client FIN")
                        conn.events.await("client close_notify")
                        assertFalse(conn.events.has("client RST"), "a clean close, not a reset: ${conn.events.timed.value}")
                    }
                    assertEquals("close 4000 t1", t1Frames.last())
                    assertEquals("close 4001 t2", t2Frames.last())
                    assertEquals(listOf("text 10", "close 4002 after close()"), lateFrames)
                    assertFalse(hook.has("T2"), "${hook.timed.value}")
                    assertEquals(0, e.webSockets.size)
                } finally {
                    c.close()
                }
            }
        }

    /**
     * `client.close()` while `webSocket { }` waits in T1 for a server that never answers its Close (the call waits for the
     * session's coroutines, so the block has not returned): the block returns at once, the connection ends cleanly.
     */
    @Test fun negative_engineCloseEndsTheT1OfAWebSocketBlock() =
        clientTest {
            val conns = CompletableDeferred<RawConnection>()
            val frames = CompletableDeferred<List<String>>()
            rawServer(false, serve = { conn ->
                conns.complete(conn)
                frames.complete(readClientFrames(conn.input))
                conn.watchEnd()
            }) { port ->
                val c = testClient(block = { install(WebSockets) })
                try {
                    val e = engine(c)
                    e.h1.webSocketCloseWaitMillis = 60_000
                    e.webSockets.hurryGraceMillis = 200 // a silent server: the grace is waited out, shortened here
                    coroutineScope {
                        val block = launch { c.webSocket("ws://127.0.0.1:$port/ws") { close(CloseReason(4000, "client bye")) } }
                        assertEquals("close 4000 client bye", withTimeout(20.seconds) { frames.await() }.last())
                        val conn = conns.await()
                        conn.events.assertClientQuietWhileServerHolds()
                        assertTrue(block.isActive, "the block waits for the server's Close")
                        c.close()
                        withTimeout(ENGINE_CLOSE_BOUND) {
                            block.join()
                            e.cleanup.join()
                        }
                        conn.events.await("client FIN")
                        assertFalse(conn.events.has("client RST"), "${conn.events.timed.value}")
                    }
                } finally {
                    c.close()
                }
            }
        }

    /**
     * The other side of the bound: with the client open, a server that never answers the Close is waited for the whole
     * close wait (T1, 600 ms here) before the client ends the connection, cleanly.
     */
    @Test fun negative_aSilentServerIsWaitedForWhileTheClientIsOpen() =
        clientTest {
            val conns = CompletableDeferred<RawConnection>()
            rawServer(false, serve = { conn ->
                conns.complete(conn)
                readClientFrames(conn.input)
                conn.watchEnd()
            }) { port ->
                testClient(block = { install(WebSockets) }).use { c ->
                    engine(c).h1.webSocketCloseWaitMillis = 600
                    val session = c.webSocketSession("ws://127.0.0.1:$port/ws")
                    val before =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    session.close(CloseReason(4000, "client bye"))
                    val conn = conns.await()
                    conn.events.await("client FIN")
                    val took = before.elapsedNow()
                    assertTrue(took >= 590.milliseconds, "the client closed after $took, before the close wait")
                    assertFalse(conn.events.has("client RST"), "${conn.events.timed.value}")
                }
            }
        }

    /**
     * HTTP/2: `client.close()` while the session waits for a server that never answers its Close ([answers] false) or
     * never ends its side of the stream: END_STREAM at once (RFC 8441 section 5: the orderly close), the server's waited
     * for the grace after both Closes, for the rest of the close wait (T1) when it never answered the Close (it may still
     * be reading it, and the reset would discard it); the stream is let go after it (the server reads the client's side to a clean end, so any RST_STREAM came
     * after the END_STREAM), and the cleanup is over at once.
     *
     * [holdWriter]: the connection's writer is held [WRITER_HELD] once the engine was closed, so the END_STREAM the session's
     * sender queued waits in the connection's queue when the wait for the server is over (the bound used up: at once).
     */
    private fun engineCloseH2(
        answers: Boolean,
        holdWriter: Boolean = false,
    ) = clientTest {
        val events = Events()
        val hook = Events()
        val frames = CompletableDeferred<List<String>>()
        tlsH2WithSilentUdp(
            enableConnectProtocol = true,
            onRequest = { _, r ->
                if (r.method != "CONNECT") return@tlsH2WithSilentUdp ok(r)
                r.invokeOnFailure { events += "client RST" }
                r.respond(200)
                val out = ByteChannel()
                launch { runCatching { r.sendBody(out, end = true) } }
                frames.complete(readClientFrames(r.body))
                if (answers) {
                    out.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                    out.flush()
                }
                launch {
                    runCatching { r.body.discard() }
                    if (r.body.closedCause == null) events += "client END_STREAM"
                }
                kotlinx.coroutines.awaitCancellation()
            },
        ) { port, _ ->
            val c = testClient(block = { install(WebSockets) })
            try {
                val e = engine(c)
                val hold = kotlin.concurrent.atomics.AtomicBoolean(false)
                if (holdWriter) {
                    e.h1.afterH2StartForTest = { client, _ ->
                        client.writerPassForTest = { if (hold.compareAndSet(true, false)) holdTheWriter() }
                    }
                }
                e.h1.h2WebSocketClosingForTest = {
                    hook += it
                    if (it == "engine closed") hold.store(true) // right before the session's END_STREAM is queued
                }
                // an unanswered Close keeps the rest of its close wait over HTTP/2 (a short one here)
                e.h1.webSocketCloseWaitMillis = if (answers) 60_000 else 1_500
                // a silent server: the grace is waited out, shortened here; well above the writer's hold with [holdWriter]
                e.webSockets.hurryGraceMillis = if (holdWriter) 600 else 200
                c.get("https://127.0.0.1:$port/")
                c.webSocketSession("wss://127.0.0.1:$port/ws").close(CloseReason(4000, "client bye"))
                assertEquals("close 4000 client bye", withTimeout(20.seconds) { frames.await() }.last())
                if (answers) hook.await("waiting")
                events.assertClientQuietWhileServerHolds()
                c.close()
                withTimeout(ENGINE_CLOSE_BOUND) { e.cleanup.join() }
                events.await("client END_STREAM")
                hook.await("engine closed")
                assertFalse(hook.has("T2"), "${hook.timed.value}")
            } finally {
                c.close()
            }
        }
    }

    /**
     * The server's Close first, the client's reply, then `client.close()` in T2 against a server that reads slowly (it has
     * not read the reply yet): our reply is the last frame of the session and may be unread, so after the client's
     * END_STREAM the server is still given the grace to read it and end its side. Before, END_STREAM and RST_STREAM CANCEL
     * went back to back, and the reset discarded the unread reply (the server saw no Close: 1006).
     */
    @Test fun negative_h2EngineCloseLeavesTheReplyToASlowServer() =
        clientTest {
            val hurried = CompletableDeferred<Unit>()
            val reset = CompletableDeferred<Unit>()
            val read = CompletableDeferred<List<String>>()
            tlsH2WithSilentUdp(
                enableConnectProtocol = true,
                onRequest = { _, r ->
                    if (r.method != "CONNECT") return@tlsH2WithSilentUdp ok(r)
                    r.invokeOnFailure { reset.complete(Unit) }
                    r.respond(200)
                    val out = ByteChannel()
                    launch { runCatching { r.sendBody(out, end = true) } }
                    out.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte())) // Close 1000
                    out.flush()
                    hurried.await()
                    // a slow reader: the client's reply stays unread a while after the client was closed
                    kotlinx.coroutines.withTimeoutOrNull(SLOW_SERVER) { reset.await() }
                    val resetFirst = reset.isCompleted
                    read.complete(readClientFrames(r.body) + listOfNotNull("reset before the read".takeIf { resetFirst }))
                    out.flushAndClose()
                    kotlinx.coroutines.awaitCancellation()
                },
            ) { port, _ ->
                val c = testClient(block = { install(WebSockets) })
                try {
                    val e = engine(c)
                    e.h1.webSocketCloseWaitMillis = 60_000
                    c.get("https://127.0.0.1:$port/")
                    withTimeout(20.seconds) { c.webSocket("wss://127.0.0.1:$port/ws") { for (f in incoming) continue } }
                    c.close()
                    hurried.complete(Unit)
                    // the reply read whole, and no RST_STREAM before it
                    assertEquals("close 1000 ", withTimeout(20.seconds) { read.await() }.last())
                    withTimeout(ENGINE_CLOSE_BOUND) { e.cleanup.join() }
                } finally {
                    c.close()
                }
            }
        }

    @Test fun negative_h2EngineCloseEndsT1AgainstASilentServer() = engineCloseH2(answers = false)

    /**
     * The engine's close of a session whose bound is used up (a server that never answered its Close) ends the stream with
     * END_STREAM, then RST_STREAM CANCEL, also when the END_STREAM still waits in the connection's queue as the wait ends:
     * the reset dropped it there (RFC 9113 section 5.4.2: the reset is the stream's last frame), and the server saw the reset
     * alone (under load 1 run in 8 of [negative_h2EngineCloseEndsT1AgainstASilentServer] timed out waiting for the
     * END_STREAM). The END_STREAM now goes out first, within the grace.
     */
    @Test fun negative_h2EngineCloseWritesTheEndStreamBeforeTheReset() = engineCloseH2(answers = false, holdWriter = true)

    @Test fun negative_h2EngineCloseEndsT2AgainstAServerThatKeepsTheStream() = engineCloseH2(answers = true)

    /**
     * HTTP/3: the same with FIN (RFC 9220 section 3): `client.close()` sends the FIN at once, the server's is waited for
     * as over HTTP/2, the server is then stopped (STOP_SENDING), and no RESET_STREAM goes: what the client sent is whole.
     */
    private fun engineCloseH3(answers: Boolean) =
        h3Test {
            val events = Events()
            val hook = Events()
            val frames = CompletableDeferred<List<String>>()
            val ep =
                Http3Endpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf("h3")
                                            identity = ClientFixtures.identity()
                                        },
                                    ).build()
                        }.build(),
                    io.kuicksilver.http3.http3Settings { enableConnectProtocol = true },
                )
            coroutineScope {
                val served =
                    launch {
                        val conn = ep.accept()
                        val s = conn.acceptRequest().acceptConnect()
                        frames.complete(readClientFrames(s.input))
                        if (answers) {
                            s.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte()))
                            s.output.flush()
                        }
                        launch {
                            runCatching { s.input.discard() }
                            events += if (s.input.closedCause == null) "client FIN" else "client reset"
                        }
                        kotlinx.coroutines.awaitCancellation()
                    }
                try {
                    val c =
                        testClient(
                            Http3Discovery.H3Only,
                            engine = { observability { qlog = FramesSent(events) } },
                            block = { install(WebSockets) },
                        )
                    try {
                        val e = engine(c)
                        e.h3.webSocketClosingForTest = { hook += it }
                        // an unanswered Close keeps the rest of its close wait over HTTP/3 (a short one here)
                        e.h3.webSocketCloseWaitMillis = if (answers) 60_000 else 1_500
                        e.webSockets.hurryGraceMillis = 200 // a silent server: the grace is waited out, shortened here
                        c.webSocketSession("wss://127.0.0.1:${ep.localAddress.port}/ws").close(CloseReason(4000, "client bye"))
                        assertEquals("close 4000 client bye", withTimeout(20.seconds) { frames.await() }.last())
                        if (answers) hook.await("waiting")
                        events.assertClientQuietWhileServerHolds()
                        c.close()
                        withTimeout(ENGINE_CLOSE_BOUND) { e.cleanup.join() }
                        events.await("client FIN")
                        hook.await("engine closed")
                        assertFalse(hook.has("T2"), "${hook.timed.value}")
                        assertFalse(events.has("client RESET_STREAM"), "${events.timed.value}")
                    } finally {
                        c.close()
                    }
                } finally {
                    served.cancel()
                    ep.close()
                }
            }
        }

    /**
     * HTTP/3, as [negative_h2EngineCloseLeavesTheReplyToASlowServer]: after the client's FIN the slow server still has the
     * grace to read the reply. Before, FIN, STOP_SENDING and the engine's CONNECTION_CLOSE followed at once, and the
     * connection's close discarded the unread reply.
     */
    @Test fun negative_h3EngineCloseLeavesTheReplyToASlowServer() =
        h3Test {
            val events = Events()
            val hurried = CompletableDeferred<Unit>()
            val read = CompletableDeferred<List<String>>()
            val ep =
                Http3Endpoint.bind(
                    InetSocketAddress("127.0.0.1", 0),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig
                                    .Builder(
                                        tlsConfig(TlsRole.Server) {
                                            alpn = listOf("h3")
                                            identity = ClientFixtures.identity()
                                        },
                                    ).build()
                        }.build(),
                    io.kuicksilver.http3.http3Settings { enableConnectProtocol = true },
                )
            coroutineScope {
                val served =
                    launch {
                        val conn = ep.accept()
                        val s = conn.acceptRequest().acceptConnect()
                        s.output.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte())) // Close 1000
                        s.output.flush()
                        hurried.await()
                        // a slow reader: the client's reply stays unread a while after the client was closed
                        kotlinx.coroutines.withTimeoutOrNull(SLOW_SERVER) { events.await("client STOP_SENDING") }
                        val stoppedFirst = events.has("client STOP_SENDING")
                        read.complete(readClientFrames(s.input) + listOfNotNull("stopped before the read".takeIf { stoppedFirst }))
                        runCatching { s.output.flushAndClose() }
                        kotlinx.coroutines.awaitCancellation()
                    }
                try {
                    val c =
                        testClient(
                            Http3Discovery.H3Only,
                            engine = { observability { qlog = FramesSent(events) } },
                            block = { install(WebSockets) },
                        )
                    try {
                        val e = engine(c)
                        e.h3.webSocketCloseWaitMillis = 60_000
                        withTimeout(20.seconds) {
                            c.webSocket("wss://127.0.0.1:${ep.localAddress.port}/ws") { for (f in incoming) continue }
                        }
                        c.close()
                        hurried.complete(Unit)
                        // the reply read whole, and no STOP_SENDING (nor the connection's close) before it
                        assertEquals("close 1000 ", withTimeout(20.seconds) { read.await() }.last(), "${events.timed.value}")
                        withTimeout(ENGINE_CLOSE_BOUND) { e.cleanup.join() }
                    } finally {
                        c.close()
                    }
                } finally {
                    served.cancel()
                    ep.close()
                }
            }
        }

    @Test fun negative_h3EngineCloseEndsT1AgainstASilentServer() = engineCloseH3(answers = false)

    @Test fun negative_h3EngineCloseEndsT2AgainstAServerThatKeepsTheStream() = engineCloseH3(answers = true)
}

/**
 * How long the engine's cleanup may take after `client.close()` with sessions waiting for their servers: far below the close
 * wait (60 s in those tests), which it used to wait out.
 */
private val ENGINE_CLOSE_BOUND = 2.seconds

/**
 * How long the connection's writer is held with the session's END_STREAM queued (engineCloseH2's holdWriter): a slow
 * transport, well within the grace (600 ms there) the END_STREAM has to go out in.
 */
private val WRITER_HELD = 200.milliseconds

/** Holds the connection's writer [WRITER_HELD]: the slow transport of engineCloseH2's holdWriter. */
private val holdTheWriter: suspend () -> Unit = { kotlinx.coroutines.delay(WRITER_HELD) }

/** How long the slow servers above hold their close once the client waits for it: a behaviour under test, not a wait. */
private val SLOW_SERVER = 300.milliseconds

/**
 * The close wait against a server that never closes, on the test's clock where the test moves it. On the real one: all that
 * follows a session's end has two close waits in all, so T2 is only seen when its timer fires less than one close wait late:
 * 200 ms was too little for a throttled host.
 */
private const val SILENT_CLOSE_WAIT = 1_000L

/**
 * A bound counts from just before the code under it starts ([WebSocketSessions.heldEndForTest] is called at once inside
 * it), so that code sees a little less of it than the bound itself; by how much depends on the host (a thread preempted
 * between the two). The slack is this fraction of the bound (a quarter: 50 ms of a 200 ms grace), so only a cut before
 * three quarters of the bound counts as early.
 */
private const val BOUND_START_SLACK_DIVISOR = 4L

/** A text frame "late" of a server's (unmasked), sent after its Close: what a client must read and drop. */
private val TRAILING = byteArrayOf(0x81.toByte(), 4) + "late".encodeToByteArray()

/** A reset or stop in a qlog packet_sent record: its type, stream and code. */
private val RESET_OR_STOP =
    Regex("\"frame_type\":\"(reset_stream|reset_stream_at|stop_sending)\",\"stream_id\":(\\d+),\"error_code\":(\\d+)")
