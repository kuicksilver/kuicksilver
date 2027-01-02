// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h1

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedByteChannelException
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.ktor.client.ClientFixtures
import io.kuicksilver.ktor.client.KuicksilverEngineConfig
import io.kuicksilver.ktor.client.clientTest
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.bytesSent
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless
 * it has already sent some error alert". The client's HTTP/1.1 closes over TLS whose close_notify cannot leave (the server
 * stopped reading, everything the client wrote is still queued) end the connection with a reset, never a FIN: the orderly
 * close past its bound ([H1Pool.closeOrderly]) and a WebSocket's close ([H1Connection.closeAfterWebSocket]). Before, both
 * closed the socket gracefully once their bound passed: when the server read on it got everything and a FIN, a cut stream.
 */
class H1CloseNotifyRuleTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_anOrderlyClosePastItsBoundResetsTheConnection() =
        clientTest {
            val pool = H1Pool(KuicksilverEngineConfig(), selector)
            pool.orderlyCloseTimeoutForTest = 500.milliseconds
            val closed = CompletableDeferred<Unit>()
            pool.orderlyCloseTookForTest = { closed.complete(Unit) }
            assertResetUnlessTaken(
                stuckThenClosed { tls, rawOut, tcp ->
                    pool.closeOrderly(tls, rawOut, tcp)
                    withTimeout(20.seconds) { closed.await() }
                },
            )
        }

    @Test fun negative_aWebSocketCloseThatCannotSendCloseNotifyResetsTheConnection() =
        clientTest {
            assertResetUnlessTaken(
                stuckThenClosed { tls, _, tcp ->
                    val conn = H1Connection(tcp, tls, tls.input, tls.output, "k", tcpIn = null)
                    // the server never closes: T2 (100 ms) passes, then this side's close_notify cannot leave within its bound
                    withTimeout(20.seconds) { conn.closeAfterWebSocket(waitMillis = 100, inputDone = Job()) }
                },
            )
        }

    /**
     * A request cut while the server reads nothing ([PooledConnection.close] with the body still queued): neither an alert
     * nor close_notify can leave, so the connection is reset within the bound.
     */
    @Test fun negative_aCutRequestThatCannotSayItsEndResetsTheConnection() =
        clientTest {
            assertResetUnlessTaken(
                stuckThenClosed { tls, _, tcp ->
                    val pool = H1Pool(KuicksilverEngineConfig(), selector)
                    pool.connectionForTest(tcp, tls, "k").close()
                    assertTrue(tls.output.isClosedForWrite, "a writer of the cut request goes on")
                    withTimeout(20.seconds) { tcp.socketContext.join() } // by the end's own bound, before the pool's close cuts it
                    pool.closeAll()
                },
            )
        }

    /** The same for a WebSocket session cut inside a frame ([H1Connection.endCutWebSocket]): the call returns once it was reset. */
    @Test fun negative_aCutWebSocketThatCannotSayItsEndResetsTheConnection() =
        clientTest {
            lateinit var conn: H1Connection
            assertEquals(
                "reset",
                stuckThenClosed({ tls, tcp -> conn = handedOver(tls, tcp) }) { tls, _, _ ->
                    withTimeout(20.seconds) { conn.endCutWebSocket() }
                    assertTrue(tls.output.isClosedForWrite, "a writer of the cut session goes on")
                }.how,
            )
        }

    /** A close of the connection (the pool's, the engine's) while its last word waits for the server resets it now, not at the bound. */
    @Test fun negative_aCloseMeanwhileCutsTheLastWordOfACutWebSocket() =
        clientTest {
            lateinit var conn: H1Connection
            assertEquals(
                "reset",
                stuckThenClosed({ tls, tcp -> conn = handedOver(tls, tcp) }) { tls, _, _ ->
                    conn.endBoundsForTest = EndBounds(word = 60.seconds)
                    coroutineScope {
                        val ending = launch(start = CoroutineStart.UNDISPATCHED) { conn.endCutWebSocket() }
                        assertTrue(ending.isActive, "the end waits for the server")
                        conn.close()
                        withTimeout(20.seconds) { ending.join() }
                    }
                }.how,
            )
        }

    /** The same when the end handler that runs the end is cancelled at its own bound: it leaves once the connection was reset. */
    @Test fun negative_aCancelledEndOfACutWebSocketResetsTheConnection() =
        clientTest {
            lateinit var conn: H1Connection
            assertEquals(
                "reset",
                stuckThenClosed({ tls, tcp -> conn = handedOver(tls, tcp) }) { tls, _, _ ->
                    conn.endBoundsForTest = EndBounds(word = 60.seconds)
                    coroutineScope {
                        val ending = launch(start = CoroutineStart.UNDISPATCHED) { conn.endCutWebSocket() }
                        withTimeout(20.seconds) { ending.cancelAndJoin() }
                    }
                }.how,
            )
        }

    /**
     * The same when the kernel takes a little more meanwhile, so the last word gets into the socket's channel but not to the
     * kernel: still a reset, as a FIN behind it would wait for the server without a bound of the session's.
     */
    @Test fun negative_aCutWebSocketWhoseLastWordStaysInTheChannelIsReset() =
        clientTest {
            lateinit var conn: H1Connection
            val stuck =
                stuckThenClosed({ tls, tcp -> conn = handedOver(tls, tcp) }, serverTakes = true) { _, _, _ ->
                    conn.endBoundsForTest = EndBounds(word = 5.seconds) // the slow reader has to open the window within it
                    withTimeout(20.seconds) { conn.endCutWebSocket() }
                }
            assertTrue(stuck.taken > 0, "the kernel took nothing meanwhile: $stuck")
            // close_notify only when the kernel had it: a host whose kernel took everything at once
            assertTrue(stuck.how == "reset" || (stuck.how == "close_notify" && stuck.left <= 0), "$stuck")
        }

    /** A connection as the engine hands it to a WebSocket session, before the session writes: the counts start here. */
    private fun handedOver(
        tls: TlsConnection,
        tcp: Socket,
    ) = H1Connection(tcp, tls, tls.input, tls.output, "k").also { it.outputTakenFromNow() }

    /**
     * A reset, or close_notify when the kernel took more of the stream while the connection ended: room for the last word
     * after all (Windows can take a little more long after it had stopped). Never a FIN alone.
     */
    private fun assertResetUnlessTaken(stuck: Stuck) =
        assertTrue(stuck.how == "reset" || (stuck.how == "close_notify" && stuck.taken > 0), "$stuck")

    /**
     * A request cut while the server is still answering it: behind close_notify and the FIN what the server sends is read and
     * dropped until it closes, and only then the socket closes. A close over unread input makes the kernel send a reset, which
     * can erase close_notify before the server read it. The socket's input is a channel of the test, so that what is read
     * from it is seen.
     */
    @Test fun negative_theServersInputIsDrainedBehindTheLastWord() =
        clientTest {
            val serverEnd = CompletableDeferred<String>()
            val listener = bindTcp(selector, "127.0.0.1", 0)
            try {
                coroutineScope {
                    val server =
                        launch(Dispatchers.IO) {
                            listener.accept().use { s ->
                                val tls = TlsConnection.server(s.openReadChannel(), s.openWriteChannel(autoFlush = true), serverConfig())
                                try {
                                    serverEnd.complete(endOf(tls.input, {}, {}))
                                    awaitCancellation()
                                } finally {
                                    tls.close()
                                }
                            }
                        }
                    val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", (listener.localAddress as InetSocketAddress).port))
                    val tls = TlsConnection.client(tcp.openReadChannel(), tcp.openWriteChannel(autoFlush = true), clientConfig())
                    try {
                        val answer = ByteChannel()
                        val waited = CompletableDeferred<Unit>()
                        val watched =
                            object : ByteReadChannel by answer {
                                override suspend fun awaitContent(min: Int): Boolean {
                                    waited.complete(Unit)
                                    return answer.awaitContent(min)
                                }
                            }
                        val conn = H1Connection(tcp, tls, tls.input, tls.output, "k", tcpIn = watched)
                        conn.endBoundsForTest = EndBounds(linger = 60.seconds)
                        conn.close()
                        assertEquals("close_notify", withTimeout(20.seconds) { serverEnd.await() })
                        withTimeout(20.seconds) { waited.await() }
                        answer.writeFully(ByteArray(64 shl 10))
                        answer.flush()
                        assertTrue(!tcp.socketContext.isCompleted, "the socket closed before the server did")
                        answer.flushAndClose()
                        withTimeout(20.seconds) { tcp.socketContext.join() }
                    } finally {
                        tls.close()
                        tcp.close()
                        server.cancel()
                    }
                }
            } finally {
                listener.close()
                selector.close()
            }
        }

    /**
     * RFC 9846 section 6.2: a response record the client cannot decrypt (one byte flipped on the way) makes ksl raise
     * bad_record_mac; the connection's close ([PooledConnection.close], its closeTransport) sends it if it has not left yet and then ends
     * the transport with a FIN (no close_notify is owed after an error alert, section 6.1), never a reset that could erase
     * the alert before the server read it.
     */
    @Test fun negative_aResponseRecordTheClientCannotDecryptEndsWithItsAlertAndAFin() =
        clientTest { alertOwedThenClosed { tcp, tls -> H1Connection(tcp, tls, tls.input, tls.output, "k").close() } }

    /**
     * The same end for a connection of a pool, and the pool's close waits for it: when [H1Pool.closeAll] returns, no end of
     * a session is still running, so the engine closes its selector (the sockets' own) only after the alert and the FIN
     * were handed on. Before, such an end ran in GlobalScope, which nothing waits for.
     */
    @Test fun negative_thePoolsCloseWaitsForTheEndOfASessionThatOwesAnAlert() =
        clientTest {
            alertOwedThenClosed { tcp, tls ->
                val pool = H1Pool(KuicksilverEngineConfig(), selector)
                pool.connectionForTest(tcp, tls, "k").close()
                withTimeout(20.seconds) { pool.closeAll() }
                assertEquals(0, pool.endsRunningForTest, "an end of a session outlived the pool's close")
            }
        }

    /**
     * The attack on that scope: a connection that ends after the pool closed (its scope is cancelled by then) still ends
     * its transport, with a reset at the least: its socket is never left open because nothing would run its end.
     */
    @Test fun negative_aSessionEndedAfterThePoolsCloseStillEndsItsTransport() =
        clientTest {
            alertOwedThenClosed(ends = "any") { tcp, tls ->
                val pool = H1Pool(KuicksilverEngineConfig(), selector)
                val conn = pool.connectionForTest(tcp, tls, "k")
                withTimeout(20.seconds) { pool.closeAll() }
                conn.close()
                assertEquals(0, pool.endsRunningForTest, "the end ran to its finish where it was started")
            }
        }

    /**
     * A TLS connection whose client read a record it cannot decrypt, so that it owes the server a bad_record_mac alert;
     * [close] ends it. Then the server reads: the client's alert and, with [ends] "fin", a FIN after it ("any": the
     * transport's end, however it came).
     */
    private suspend fun alertOwedThenClosed(
        ends: String = "fin",
        close: suspend (Socket, TlsConnection) -> Unit,
    ) {
        run {
            val listener = bindTcp(selector, "127.0.0.1", 0)
            val serverScope = kotlinx.coroutines.CoroutineScope(Dispatchers.IO + Job())
            try {
                val port = (listener.localAddress as InetSocketAddress).port
                val accepted = serverScope.async { listener.accept() }
                val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                val s = withTimeout(20.seconds) { accepted.await() }
                val sIn = s.openReadChannel()
                val sOut = s.openWriteChannel(autoFlush = true)
                val out =
                    io.ktor.utils.io
                        .ByteChannel()
                val armed = CompletableDeferred<Unit>()
                serverScope.launch {
                    val buf = ByteArray(64 shl 10)
                    var flipped = false
                    while (true) {
                        val n = runCatching { out.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
                        if (n < 0) break
                        if (armed.isCompleted && !flipped && n > 0) {
                            flipped = true
                            buf[n - 1] = (buf[n - 1].toInt() xor 1).toByte()
                        }
                        // the server's last records may come once the client's reset has ended the socket
                        val sent =
                            runCatching {
                                sOut.writeFully(buf, 0, n)
                                sOut.flush()
                            }
                        if (sent.isFailure) break
                    }
                }
                val serverTls = serverScope.async { TlsConnection.server(sIn, out, serverConfig()) }
                val tls = TlsConnection.client(tcp.openReadChannel(), tcp.openWriteChannel(autoFlush = true), clientConfig())
                val st = withTimeout(20.seconds) { serverTls.await() }
                try {
                    armed.complete(Unit)
                    st.output.writeFully(ByteArray(100), 0, 100)
                    st.output.flush()
                    val failure = runCatching { withTimeout(10.seconds) { tls.input.readAvailable(ByteArray(1), 0, 1) } }.exceptionOrNull()
                    assertTrue(failure != null && failure !is CancellationException, "the corrupted record failed the read: $failure")
                    close(tcp, tls)
                    val alert = runCatching { withTimeout(10.seconds) { st.input.readAvailable(ByteArray(1), 0, 1) } }.exceptionOrNull()
                    if (ends == "any") {
                        assertTrue(alert != null && alert !is CancellationException, "the server's read ended: $alert")
                        return
                    }
                    val received = generateSequence(alert) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                    assertEquals("bad_record_mac", received?.description, "the server read the client's alert, not $alert")
                    val buf = ByteArray(64 shl 10)
                    val end =
                        runCatching {
                            withTimeout(10.seconds) {
                                while (sIn.readAvailable(buf, 0, buf.size) >=
                                    0
                                ) {
                                    continue
                                }
                            }
                        }.exceptionOrNull()
                    assertEquals(null, end ?: sIn.closedCause, "the transport ended with a FIN after the alert, not a reset")
                } finally {
                    st.close()
                    tls.close()
                    tcp.close()
                    s.close()
                }
            } finally {
                serverScope.cancel()
                listener.close()
                selector.close()
            }
        }
    }

    private fun serverConfig() =
        tlsConfig(TlsRole.Server) {
            identity = ClientFixtures.identity()
            alpn = listOf("http/1.1")
        }

    private fun clientConfig() =
        tlsConfig(TlsRole.Client) {
            serverName = "server.test"
            trust = ClientFixtures.trust
            alpn = listOf("http/1.1")
        }

    private val selector = SelectorManager(Dispatchers.IO)

    /**
     * A TLS connection whose server reads nothing: the client writes until its writes stop going through, then [close]s it.
     * Then the server reads to the end of the client's stream: what ended it.
     *
     * macOS can drop the client's reset (CI 20: the client's connection gone from the kernel's table, the server's
     * ESTABLISHED with nothing queued after it read all 4 MB, and one byte from the server 30 s later drew a reset at once;
     * a FIN would have left the server's side in CLOSE_WAIT, a reset its kernel took would show it CLOSED). So the server
     * sends one byte each time its read was quiet for a second once the client's TCP socket is done: its job completed and,
     * where the kernel's table is read ([kernelEnds]), its end no longer ESTABLISHED (on the JVM the job completes
     * before the JDK closes a channel registered with a selector, at the selector's next pass). A host answers a segment for
     * a connection it no longer has with a reset (RFC 9293 section 3.10.7.1), which then ends the read. A FIN must not pass
     * for it (XNU resets data that reaches a closed socket whose tail still waits): normally it arrives in order after the
     * client's data, before the read goes quiet, and ends the read as "fin"; one that waits (behind a lost window update)
     * shows in the kernel's ends read as the byte goes, and a reset after the byte is then returned as "fin: ..."
     * ([finShownBy]). The ends are read on macOS's JVM only: elsewhere that waiting FIN leaves only the timing (ktor-network's
     * TlsCloseNotifyRuleTest checks both sides of the byte, and the native server's end).
     *
     * [opened] runs before the first write. With [serverTakes] the server reads while [close] runs, until the client's
     * kernel took more.
     */
    private suspend fun stuckThenClosed(
        opened: (TlsConnection, Socket) -> Unit = { _, _ -> },
        serverTakes: Boolean = false,
        close: suspend (TlsConnection, io.ktor.utils.io.ByteWriteChannel, Socket) -> Unit,
    ): Stuck =
        coroutineScope {
            val listener = bindTcp(selector, "127.0.0.1", 0)
            try {
                val port = (listener.localAddress as InetSocketAddress).port
                val readOn = CompletableDeferred<Unit>()
                val takeSome = CompletableDeferred<() -> Boolean>() // completed with: whether the client's kernel took more
                val sendNow = CompletableDeferred<Unit>()
                val byteSent = CompletableDeferred<String>()
                val probes = Channel<Unit>(Channel.CONFLATED)
                val probed = MutableStateFlow<String?>(null) // both sides' state when the first byte was allowed
                val probedEnds = MutableStateFlow<Pair<String, String>?>(null) // the kernel's ends then
                val clientTcp = MutableStateFlow<Socket?>(null) // set by the test, read by the server's coroutine
                val serverRead = MutableStateFlow(0L) // the server's coroutine writes it, the failure message reads it
                val server =
                    async {
                        val s = listener.accept()
                        val tls =
                            TlsConnection.server(s.openReadChannel(), s.openWriteChannel(autoFlush = true), serverConfig())
                        try {
                            if (serverTakes) {
                                val took = takeSome.await()
                                val piece = ByteArray(16 shl 10)
                                // slowly: what is read opens the window a moment later, and a kernel that takes everything has no last word left
                                while (!took() && tls.input.readAvailable(piece, 0, piece.size) >= 0) delay(10.milliseconds)
                            }
                            readOn.await()
                            coroutineScope {
                                launch {
                                    sendNow.await()
                                    probes.trySend(Unit)
                                }
                                launch {
                                    try {
                                        for (request in probes) {
                                            try {
                                                tls.output.writeFully(ByteArray(1), 0, 1)
                                                tls.output.flush()
                                                byteSent.complete("written")
                                            } catch (e: Throwable) {
                                                if (e is CancellationException) throw e
                                                byteSent.complete("failed: $e")
                                            }
                                        }
                                    } finally {
                                        byteSent.complete("the read ended before the write returned")
                                    }
                                }
                                val quiet: () -> Unit = {
                                    // the client's socket is done: a byte can no longer reach a client still there
                                    clientTcp.value?.takeIf { it.socketContext.isCompleted }?.let {
                                        val ends = kernelEnds(it, s)
                                        if (ends.first != "ESTABLISHED") {
                                            if (probedEnds.value == null) {
                                                probedEnds.value = ends
                                                probed.value =
                                                    "kernel[${kernelTcpStateForTest(it)}]; server read ${serverRead.value} bytes"
                                            }
                                            probes.trySend(Unit)
                                        }
                                    }
                                }
                                endOf(tls.input, quiet) { serverRead.value = it }.also { coroutineContext.cancelChildren() }
                            }
                        } finally {
                            tls.close()
                            s.close()
                        }
                    }
                val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).also { clientTcp.value = it }
                val rawOut = tcp.openWriteChannel(autoFlush = true)
                val tls = TlsConnection.client(tcp.openReadChannel(), rawOut, clientConfig())
                try {
                    // the handshake's last flight is in the kernel, as the request is when the engine hands a connection over: the
                    // counts start here, and bytes still on their way would pass for the same number of later ones
                    withTimeout(20.seconds) { while (kernelTook(tcp) < tls.ciphertextSent) delay(1.milliseconds) }
                    opened(tls, tcp)
                    // until for a second no chunk went through and the kernel took nothing: the buffers are full. A kernel
                    // that still takes a little would leave room for the last word
                    val chunk = ByteArray(64 shl 10)
                    var full: Long
                    do {
                        full = kernelTook(tcp)
                        val written =
                            withTimeoutOrNull(1.seconds) {
                                tls.output.writeFully(chunk, 0, chunk.size)
                                tls.output.flush()
                            }
                    } while (written != null || kernelTook(tcp) != full)
                    takeSome.complete { kernelTook(tcp) != full }
                    close(tls, rawOut, tcp)
                    val taken = kernelTook(tcp)
                    readOn.complete(Unit)
                    val end = withTimeoutOrNull(30.seconds) { server.await() }
                    // the server's kernel lost the client's reset: the byte drew another (the evidence, in CI's log)
                    val probedAt = probed.value
                    if (end != null && probedAt != null) {
                        println("H1CloseNotifyRuleTest: the server's byte drew the end $end; before it: $probedAt")
                    }
                    // a reset after the byte while the kernel showed a FIN is that FIN
                    val finShown = probedEnds.value?.takeIf { end == "reset" }?.let { ends -> finShownBy(ends)?.let { "$it ($ends)" } }
                    val how =
                        finShown?.let { "fin: the server's byte drew the reset, but $it" } ?: end ?: run {
                            // the failure says what each side shows, then what one byte from the server brings
                            val before = "client tcp ${tcp.socketContext} kernel[${kernelTcpStateForTest(
                                tcp,
                            )}]; server read ${serverRead.value} bytes; the first byte allowed after ${probed.value}"
                            sendNow.complete(Unit)
                            val wrote = withTimeoutOrNull(5.seconds) { byteSent.await() } ?: "no answer from the write in 5 s"
                            val after =
                                runCatching { withTimeoutOrNull(5.seconds) { server.await() } ?: "none in 5 s" }
                                    .getOrElse { "the server failed: $it" }
                            fail(
                                "no end of the client's stream in 30 s: $before. Then the server's byte: $wrote; the end after " +
                                    "it: $after; client tcp ${tcp.socketContext} kernel[${kernelTcpStateForTest(tcp)}]",
                            )
                        }
                    Stuck(how, taken - full, tls.ciphertextSent - taken)
                } finally {
                    takeSome.complete { true }
                    readOn.complete(Unit)
                    tls.close()
                    tcp.close()
                }
            } finally {
                listener.close()
                selector.close()
            }
        }

    private fun kernelTook(tcp: Socket): Long = tcp.bytesSent ?: fail("the socket does not count what its kernel took")

    /**
     * How a stuck connection ended for the server ([endOf]), what the client's kernel took while it ended ([taken]), and
     * what the session had written by then that the kernel had not taken ([left]; without the handshake's records).
     */
    private data class Stuck(
        val how: String,
        val taken: Long,
        val left: Long,
    )

    /**
     * Reads [r] to its end: "close_notify" (a clean end), "reset" (the transport failed), or "fin: <failure>" (a truncation).
     * [quiet] runs each time nothing came for a second; [read] gets the count read so far (the failure message's).
     */
    private suspend fun endOf(
        r: ByteReadChannel,
        quiet: () -> Unit,
        read: (Long) -> Unit,
    ): String {
        val buf = ByteArray(64 shl 10)
        var total = 0L
        val failure =
            runCatching {
                while (true) {
                    val n = withTimeoutOrNull(1.seconds) { r.readAvailable(buf, 0, buf.size) }
                    if (n == null) {
                        quiet()
                        continue
                    }
                    if (n < 0) break
                    total += n
                    read(total)
                }
            }.exceptionOrNull() ?: r.closedCause
                ?: return "close_notify"
        // a FIN without close_notify is the session's truncation alone; a reset carries the transport's failure under it
        val transport =
            generateSequence(failure) { it.cause }.any {
                it !is TlsException && it !is ClosedByteChannelException && it !is CancellationException
            }
        return if (transport) "reset" else "fin: $failure"
    }
}
