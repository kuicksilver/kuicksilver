// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedByteChannelException
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TlsException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless
 * it has already sent some error alert". A TLS socket's close that could not get its close_notify out (the socket's scope
 * cancelled while the close waits behind a peer that does not read, the close's bound passed first) ends the connection with
 * a reset, never a FIN: a FIN after the last records reads as a complete stream to a peer that takes a missing close_notify
 * lightly, and the stream was cut. Before, the close's cleanup closed the raw socket gracefully there: once the peer read on,
 * it got everything queued and a FIN.
 */
class TlsCloseNotifyRuleTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_aCloseCancelledWhileItWaitsForTheWriterResetsTheConnection(): Unit =
        closeWithoutCloseNotify(bound = null, cancelScope = true)

    /**
     * A model, not a proof: the same close through [ResetLosingRelay], which loses the client's reset and every segment a
     * real host would answer the server with until the server sends data. With the server's byte after a quiet second
     * ([ServerRead]) the end is the reset that answers it. It shows what the byte does when a reset is lost.
     * That macOS lost real ones is shown by CI 20's state (see [closeWithoutCloseNotify]).
     */
    @Test fun negative_aResetLostOnTheWayIsSeenOnceTheServerSends(): Unit =
        closeWithoutCloseNotify(bound = null, cancelScope = true, resetLost = true)

    /**
     * The check of [ServerRead]'s byte itself: a client still open, which wrote and then stopped, gets no end from the
     * server's byte, which is sent (the read was quiet for a second) and taken. The byte draws a reset only from a
     * connection that is gone.
     */
    @Test fun negative_aClientStillOpenGetsNoEndFromTheServersByte(): Unit =
        runBlocking {
            val accepted = CompletableDeferred<TlsSocket>()
            val readOn = CompletableDeferred<Unit>()
            val seen = CompletableDeferred<ServerRead.End>()
            val read = ServerRead()
            val srv =
                LoopbackServer.start { s ->
                    accepted.complete(s)
                    readOn.await()
                    seen.complete(read.run(s.openReadChannel(), byteSender(s)))
                }
            try {
                val c = withTimeout(20.seconds) { srv.client() }
                // the gate of the cut-stream tests, true here: the byte goes to a client that is open
                read.mayProbe = { true }
                try {
                    withTimeout(20.seconds) { accepted.await() }
                    // a stream that stops: the server reads it all, then nothing comes
                    val out = c.openWriteChannel(autoFlush = true)
                    withTimeout(20.seconds) {
                        out.writeFully(ByteArray(1 shl 20))
                        out.flush()
                    }
                    readOn.complete(Unit)
                    assertEquals("written", withTimeout(20.seconds) { read.byteSent.await() }, "the server's byte")
                    val end = withTimeoutOrNull(2.seconds) { seen.await() }
                    assertEquals(null, end, "the end the server saw of a client still open, after ${read.bytes} bytes")
                    assertEquals(1L shl 20, read.bytes, "what the server read before its byte")
                } finally {
                    c.abort()
                }
            } finally {
                readOn.complete(Unit)
                srv.close()
            }
        }

    /**
     * The other check of the byte: a FIN is never taken for a lost reset. A plain TCP client fills the connection while
     * the server does not read, then closes gracefully (its write side drains, then a FIN). The server reads with the
     * cut-stream tests' gate: here the client's data and its FIN come before any quiet second, so the read ends with -1
     * and no cause, the clean end, and no byte goes out. That FIN cannot be stalled on loopback on purpose (it waits only
     * behind a lost window update), so the stall is checked on the kernel's view instead: the ends this FIN left (the
     * client's FIN_WAIT_2, the server's CLOSE_WAIT) judge a reset after the server's byte as the FIN it is ([judged]),
     * where the platform reads them.
     */
    @Test fun negative_aFinIsNeverTakenForALostReset(): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val listener = bindTcp(selector, "127.0.0.1", 0)
                try {
                    val port = (listener.localAddress as InetSocketAddress).port
                    val client = withTimeout(20.seconds) { connectTcp(selector, InetSocketAddress("127.0.0.1", port)) }
                    try {
                        val peer = withTimeout(20.seconds) { listener.accept() }
                        try {
                            val read = ServerRead()
                            read.mayProbe = { client.socketContext.isCompleted }
                            val writer = fillUntilStuck(client.openWriteChannel(autoFlush = true)) { kernelBufferBytes(client, peer) }
                            client.close()
                            val end =
                                withTimeout(30.seconds) {
                                    val w = lazy { peer.openWriteChannel(autoFlush = true) }
                                    read.run(peer.openReadChannel()) {
                                        w.value.writeFully(ByteArray(1))
                                        w.value.flush()
                                    }
                                }
                            withTimeout(20.seconds) { writer.await() }
                            assertEquals("close_notify", end.verdict, "a FIN reads as the clean end (${end.path})")
                            assertFalse(end.afterByte, "the FIN came before any byte (${end.path})")
                            assertEquals(0, read.probes, "the server's bytes before the FIN")
                            // as if the FIN had waited and the server's byte had drawn XNU's reset for data after a close
                            val ends = kernelEnds(client, peer)
                            if (ends.client != KernelEnds.UNKNOWN || ends.server != KernelEnds.UNKNOWN) {
                                val stalled = ServerRead.End("reset", "the reset the byte drew (a model)", end.bytes, afterByte = true)
                                val verdict = judged(stalled, ends)
                                assertTrue(verdict.startsWith("fin"), "a reset after the byte, with the ends a FIN left ($ends): $verdict")
                            }
                        } finally {
                            peer.close()
                        }
                    } finally {
                        client.close()
                    }
                } finally {
                    listener.close()
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A guard, not a reproduction: the close's bound passes before close_notify left. The bound's own watchdog aborts the
     * socket at that moment as well (it did before the rule), so the close's drain bound alone is not reachable here.
     */
    @Test fun negative_aCloseWhoseBoundPassesBeforeCloseNotifyResetsTheConnection(): Unit =
        closeWithoutCloseNotify(bound = 1.seconds, cancelScope = false)

    /**
     * RFC 9846 section 6.2: a record the client cannot decrypt (one byte of it flipped on the way) makes ksl raise
     * bad_record_mac, which goes out to the server; the client's close after it then ends the connection with a FIN
     * after the alert, as no close_notify is owed after an error alert (section 6.1). A reset there could erase the alert
     * before the server read it; the rule that a close without close_notify resets took it for a stream cut short.
     */
    @Test fun negative_aRecordTheClientCannotDecryptEndsWithItsAlertAndAFin(): Unit = corruptedRecord(lateRead = false)

    /**
     * The same, with the client's read coming only once the failure reached its channel (the relay ended): ktor's
     * `readAvailable` answers -1 on a channel cancelled with a cause when no read waits there, and only `closedCause`
     * tells that failure from a clean end. A slow reader saw "no failure" there (CI 12, jdk-compat 25).
     */
    @Test fun negative_aReadAfterTheCorruptedRecordFailedTheChannelStillFails(): Unit = corruptedRecord(lateRead = true)

    private fun corruptedRecord(lateRead: Boolean): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val listener = bindTcp(selector, "127.0.0.1", 0)
                val port = (listener.localAddress as InetSocketAddress).port
                val ready = CompletableDeferred<CorruptingServer>()
                // the server's coroutines live outside this test's scope, which would wait for them; close() ends them
                val serverScope = kotlinx.coroutines.CoroutineScope(Dispatchers.IO + Job())
                serverScope.launch {
                    val accepted = CorruptingServer(listener.accept(), serverScope)
                    // accepted after the test gave up on it: nobody else closes it
                    if (!ready.complete(accepted)) accepted.closeSocket()
                }
                val c = withTimeout(20.seconds) { connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(clientConfig()) }
                var serverTls: TlsConnection? = null
                try {
                    val s = withTimeout(20.seconds) { ready.await() }
                    val tls = withTimeout(20.seconds) { s.tls.await() }
                    serverTls = tls
                    val relay = CompletableDeferred<Job>()
                    c.afterReadRelayStartForTest = { relay.complete(it.job) }
                    val r = c.openReadChannel()
                    s.armed = true
                    tls.output.writeFully(ByteArray(100), 0, 100)
                    tls.output.flush()
                    // the relay ends only once the session's input failed, after failing the application's channel
                    if (lateRead) withTimeout(10.seconds) { relay.await().join() }
                    val failure =
                        runCatching {
                            withTimeout(10.seconds) {
                                // -1 on a channel that failed before the read began: its cause is the failure
                                val n = r.readAvailable(ByteArray(1), 0, 1)
                                if (n < 0) r.closedCause?.let { throw it }
                            }
                        }.exceptionOrNull()
                    assertTrue(failure != null && failure !is CancellationException, "the corrupted record failed the read: $failure")
                    assertTrue(
                        generateSequence(failure) { it.cause }.any { it is TlsException },
                        "the read failed with the session's TLS failure: $failure",
                    )
                    c.close()
                    val alert = runCatching { withTimeout(10.seconds) { tls.input.readAvailable(ByteArray(1), 0, 1) } }.exceptionOrNull()
                    val received = generateSequence(alert) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                    assertEquals("bad_record_mac", received?.description, "the server read the client's alert, not $alert")
                    assertEquals("fin", withTimeout(10.seconds) { s.transportEnd() }, "the end after the alert")
                } finally {
                    c.abort()
                    serverTls?.close()
                    serverScope.cancel()
                    // the accepted socket: transportEnd closes it, but not when the test failed before it; a ready that
                    // cannot be failed is complete, so its await returns at once
                    if (!ready.completeExceptionally(CancellationException("the test ended"))) ready.await().closeSocket()
                    listener.close()
                }
            } finally {
                selector.close()
            }
        }

    /**
     * The application's stream fails as the close begins (the hook in the write pump: the handler's channel fails, then the
     * socket closes): the write pump fails the stream with internal_error (failTls), while the close is under way. Only one
     * end of the transport reads and drops the peer's input after the alert, and only once the session's pumps ended: two
     * readers of the raw input (failTls's linger beside the close's own, or a linger beside the reader pump) move one ktor
     * channel's buffer under each other. The client reads internal_error, then the end.
     */
    @Test fun negative_aStreamFailingAsTheCloseBeginsLingersOnceAfterThePumps(): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val listener = bindTcp(selector, "127.0.0.1", 0)
                try {
                    lingerOnceAfterThePumps(selector, listener)
                } finally {
                    listener.close()
                }
            } finally {
                selector.close()
            }
        }

    private suspend fun lingerOnceAfterThePumps(
        selector: SelectorManager,
        listener: io.ktor.network.sockets.ServerSocket,
    ): Unit =
        kotlinx.coroutines.coroutineScope {
            val port = (listener.localAddress as InetSocketAddress).port
            val seen =
                async {
                    val sock = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(clientConfig())
                    try {
                        val input = sock.openReadChannel()
                        val buf = ByteArray(64 shl 10)
                        runCatching {
                            withTimeout(20.seconds) {
                                while (input.readAvailable(buf, 0, buf.size) >= 0) continue
                                input.closedCause?.let { throw it }
                            }
                        }.exceptionOrNull()
                    } finally {
                        sock.close()
                    }
                }
            val sock = withTimeout(20.seconds) { listener.accept().tlsServer(serverConfig()) }
            val lingers = kotlinx.coroutines.channels.Channel<Boolean>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            sock.lingerStartForTest = { pumpsEnded -> lingers.trySend(pumpsEnded) }
            val out = sock.openWriteChannel()
            sock.beforePumpTakesForTest = {
                sock.beforePumpTakesForTest = null
                out.cancel(kotlinx.io.IOException("the handler failed"))
                sock.close()
            }
            runCatching {
                out.writeFully(ByteArray(64 shl 10))
                out.flush()
            }
            val failure = withTimeout(30.seconds) { seen.await() }
            val alert = generateSequence(failure) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
            assertEquals(80, alert?.code, "the client read internal_error, not $failure")
            withTimeout(20.seconds) { sock.socketContext.join() }
            lingers.close()
            val started = mutableListOf<Boolean>()
            for (l in lingers) started += l
            assertEquals(listOf(true), started, "one linger, after the session's pumps ended")
        }

    /**
     * A TLS server over an accepted socket whose output flips the last byte of the next chunk once [armed]: inside the
     * last record's authentication tag, so the client fails it with bad_record_mac.
     */
    private class CorruptingServer(
        private val socket: io.ktor.network.sockets.Socket,
        scope: kotlinx.coroutines.CoroutineScope,
    ) {
        @kotlin.concurrent.Volatile var armed = false
        private val rawIn = socket.openReadChannel()
        private val rawOut = socket.openWriteChannel(autoFlush = true)
        private val out = ByteChannel()
        val tls: kotlinx.coroutines.Deferred<TlsConnection>

        init {
            scope.launch {
                val buf = ByteArray(64 shl 10)
                while (true) {
                    val n = runCatching { out.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
                    if (n < 0) break
                    if (armed && n > 0) {
                        armed = false
                        buf[n - 1] = (buf[n - 1].toInt() xor 1).toByte()
                    }
                    rawOut.writeFully(buf, 0, n)
                    rawOut.flush()
                }
            }
            tls = scope.async { TlsConnection.server(rawIn, out, serverConfig()) }
        }

        /** Once the session ended on the client's alert: how the client's transport ended, "fin" or "reset: <failure>". */
        suspend fun transportEnd(): String {
            val buf = ByteArray(64 shl 10)
            val failure = runCatching { while (rawIn.readAvailable(buf, 0, buf.size) >= 0) continue }.exceptionOrNull()
            val end = if (failure == null && rawIn.closedCause == null) "fin" else "reset: ${failure ?: rawIn.closedCause}"
            socket.close()
            return end
        }

        fun closeSocket() = socket.close()
    }

    /**
     * The client fills the connection while the server does not read, then closes ([bound]): the close waits for the write
     * pump behind the full connection. [cancelScope]: the socket's scope is cancelled there; with a [bound], the server
     * waits for it to pass. Then the server reads to the end of the client's stream, which must be a reset, never a FIN
     * nor close_notify.
     *
     * macOS can drop the client's reset: in CI 20 (H1CloseNotifyRuleTest, the same shape) the client's connection was
     * gone from the kernel's table, the server's was ESTABLISHED with nothing queued after it had read all 4 MB, and 30 s
     * later one byte from the server drew a reset at once. A FIN would have left the server's side in CLOSE_WAIT (and
     * the client's in FIN_WAIT_2), a reset the server's kernel took would show it CLOSED: neither came, the reset was lost
     * between the two kernels on loopback (a zero window's sequence check or the rate limits of challenge ACKs and
     * resets; which one is not shown). So, as a host answers a segment for a connection it no longer has with a reset
     * (RFC 9293 section 3.10.7.1), the server sends one byte once its read has been quiet for a second and the client's
     * socket is done ([clientGone]), and again each quiet second after: the reset that answers it is the end. A FIN must
     * not pass for it: an orderly close whose tail still waits behind the server's window would answer the byte with a
     * reset too (XNU resets data that reaches a closed socket). Normally the client's data and FIN arrive in order before
     * the read goes quiet, and the read ends with -1, a "fin" verdict; a FIN that waits (behind a lost window update)
     * shows in the kernel's table, read as the byte goes ([kernelEnds]): a reset after the byte with the client's
     * end in FIN_WAIT_1/FIN_WAIT_2/CLOSING/TIME_WAIT, or the server's in CLOSE_WAIT, is judged a FIN ([judged],
     * [negative_aFinIsNeverTakenForALostReset]). The table is read on macOS's JVM (both ends) and on Kotlin/Native (the
     * server's end only: the client's descriptor is closed); a FIN that waits there, and anywhere on Linux's and Android's
     * JVM, leaves only the timing: a quiet second with the tail still unsent, which a loopback reader does not see unless
     * a window update was lost. A client still open answers nothing ([negative_aClientStillOpenGetsNoEndFromTheServersByte]).
     * When no end comes in 30 s, the failure says what the kernel and both sockets show, then what one more byte brought.
     * [resetLost]: through [ResetLosingRelay] (a model, see its test).
     */
    private fun closeWithoutCloseNotify(
        bound: Duration?,
        cancelScope: Boolean,
        resetLost: Boolean = false,
    ): Unit =
        runBlocking {
            val accepted = CompletableDeferred<TlsSocket>()
            val readOn = CompletableDeferred<Unit>()
            val seen = CompletableDeferred<ServerRead.End>()
            val read = ServerRead()
            val srv =
                LoopbackServer.start { s ->
                    accepted.complete(s)
                    readOn.await()
                    seen.complete(read.run(s.openReadChannel(), byteSender(s)))
                }
            val relay = if (resetLost) ResetLosingRelay.start(srv.port) else null
            val scope = Job()
            try {
                val c = withTimeout(20.seconds) { relay?.client(clientConfig(), scope) ?: srv.client(context = scope) }
                try {
                    c.closeTimeout = bound
                    val s = withTimeout(20.seconds) { accepted.await() }
                    read.mayProbe = { clientGone(c, s, read) }
                    val writer = fillUntilStuck(c.openWriteChannel(autoFlush = true)) { kernelBufferBytes(c, s) }
                    c.close()
                    // the close took the application's channel (its writer fails now) and waits for the write pump, which
                    // waits behind the full connection
                    withTimeout(20.seconds) { writer.await() }
                    if (cancelScope) scope.cancel()
                    // with a bound, the server reads only once the close is over (its bound passed): read earlier, the close
                    // would still get its close_notify out in time
                    if (bound != null) withTimeout(bound + 20.seconds) { c.socketContext.join() }
                    readOn.complete(Unit)
                    val end = withTimeoutOrNull(30.seconds) { seen.await() } ?: fail(noEnd(c, s, read, seen))
                    assertEquals(
                        "reset",
                        judged(end, read.probedEnds),
                        "how the client's stream ended (${end.path}, ${end.bytes} bytes read, ${read.probes} bytes sent, " +
                            "first after ${read.probedState})",
                    )
                    if (relay == null) {
                        // the server's kernel lost the client's reset: the byte drew another (the evidence, in CI's log)
                        val probedAt = read.probedState
                        if (end.afterByte && probedAt != null) {
                            println("TlsCloseNotifyRuleTest: the server's byte drew the reset; before it: $probedAt")
                        }
                    } else {
                        assertTrue(end.afterByte, "the model's reset answered the server's byte (${end.path})")
                        assertTrue(
                            relay.resetLost != null && relay.answeredWithReset,
                            "the relay lost the client's reset and answered the server's byte",
                        )
                    }
                } finally {
                    c.abort()
                }
            } finally {
                readOn.complete(Unit)
                relay?.close()
                srv.close()
            }
        }

    /**
     * The gate of the server's byte ([ServerRead.mayProbe]): the client's TCP socket's job completed and, where the
     * kernel's table is read ([kernelEnds]), the client's end is no longer ESTABLISHED. The job alone is not the
     * descriptor's close on the JVM: the JDK closes a channel registered with a selector only at the selector's next pass,
     * and until then a byte reaches a client that is still there. Records the kernel's ends and both sockets' state the
     * first time it opens ([judged], the failure message and CI's log).
     */
    private fun clientGone(
        c: TlsSocket,
        s: TlsSocket,
        read: ServerRead,
    ): Boolean {
        if (!c.rawSocket.socketContext.isCompleted) return false
        val ends = kernelEnds(c, s)
        if (ends.client == "ESTABLISHED") return false
        if (read.probedEnds == null) {
            read.probedEnds = ends
            read.probedState = "$ends; client ${rawStateForTest(c)}; server ${rawStateForTest(s)}; the server read ${read.bytes} bytes"
        }
        return true
    }

    /**
     * [end]'s verdict, but a reset that came after the server's byte while the kernel's [ends] (read as the byte went)
     * showed a FIN is that FIN: "fin: ..." ([finShownBy]).
     */
    private fun judged(
        end: ServerRead.End,
        ends: KernelEnds?,
    ): String {
        if (end.verdict != "reset" || !end.afterByte || ends == null) return end.verdict
        return finShownBy(ends)?.let { "fin: the server's byte drew the reset, but $it ($ends)" } ?: end.verdict
    }

    /**
     * The failure for a server that saw no end in 30 s: both sockets' state (the kernel's TCP state of each descriptor
     * where the platform tells it, the JVM channel's open and registered state), what the server read; then the server
     * sends one byte more, and the message says how the write went and what end, if any, came after it, with the state again.
     */
    private suspend fun noEnd(
        c: TlsSocket,
        s: TlsSocket,
        read: ServerRead,
        seen: CompletableDeferred<ServerRead.End>,
    ): String {
        val before =
            "client ${rawStateForTest(c)}; server ${rawStateForTest(s)}; the server read ${read.bytes} bytes; " +
                "${read.probes} bytes sent, the first after ${read.probedState}"
        read.sendNow.complete(Unit)
        val wrote = withTimeoutOrNull(5.seconds) { read.byteSent.await() } ?: "no answer from the write in 5 s"
        val after = withTimeoutOrNull(5.seconds) { seen.await() }?.toString() ?: "none in 5 s"
        return "no end of the client's stream in 30 s: $before. Then the server's byte: $wrote; the end after it: $after; " +
            "client ${rawStateForTest(c)}; server ${rawStateForTest(s)}"
    }

    /** Writes one byte to the client on each call ([ServerRead]'s byte): the socket's write channel opens once. */
    private fun byteSender(s: TlsSocket): suspend () -> Unit {
        val w = lazy { s.openWriteChannel(autoFlush = true) }
        return {
            w.value.writeFully(ByteArray(1))
            w.value.flush()
        }
    }

    /**
     * The server's read of the client's stream to its end. [End.verdict]: "close_notify" (a clean end), "reset" (the
     * transport failed), or "fin: <failure>" (a truncation); [End.path]: how the read got there (a -1 and the channel's
     * cause, or the exception the read threw). The server sends one byte to the client each time nothing came for a
     * second and [mayProbe] says yes, and once when [sendNow] completes ([byteSent] says how the first write went):
     * a host answers a segment for a connection it no longer has with a reset (RFC 9293 section 3.10.7.1). [End.afterByte]
     * says whether the end came after a byte was asked for: a reset the read loop saw by itself comes before it.
     */
    private class ServerRead {
        data class End(
            val verdict: String,
            val path: String,
            val bytes: Long,
            val afterByte: Boolean,
        )

        @Volatile var bytes = 0L
            private set

        /** Whether a quiet read sends its byte now; set by the test once it has the sockets. */
        @Volatile var mayProbe: () -> Boolean = { false }

        /** The bytes the server sent (each quiet second it was allowed to). */
        @Volatile var probes = 0
            private set

        /** Both sockets' state when the first byte was allowed ([clientGone]), or null. */
        @Volatile var probedState: String? = null

        /** The kernel's ends when the first byte was allowed ([clientGone]), or null. */
        @Volatile var probedEnds: KernelEnds? = null

        val sendNow = CompletableDeferred<Unit>()
        val byteSent = CompletableDeferred<String>()

        @Volatile private var asked = false

        suspend fun run(
            r: ByteReadChannel,
            sendOne: suspend () -> Unit,
        ): End =
            coroutineScope {
                val requests = Channel<Unit>(Channel.CONFLATED)
                val sender =
                    launch {
                        try {
                            for (request in requests) {
                                try {
                                    sendOne()
                                    probes++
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
                val asker =
                    launch {
                        sendNow.await()
                        asked = true
                        requests.trySend(Unit)
                    }
                val buf = ByteArray(64 shl 10)
                var minusOne = false
                val thrown =
                    runCatching {
                        while (true) {
                            val n = withTimeoutOrNull(QUIET_BEFORE_SEND) { r.readAvailable(buf, 0, buf.size) }
                            if (n == null) {
                                if (mayProbe()) {
                                    asked = true
                                    requests.trySend(Unit)
                                }
                            } else if (n < 0) {
                                minusOne = true
                                break
                            } else {
                                bytes += n
                            }
                        }
                    }.exceptionOrNull()
                val afterByte = asked
                asker.cancel()
                requests.close()
                sender.cancel()
                val failure = thrown ?: r.closedCause
                val path = if (minusOne) "read -1, the channel's cause ${r.closedCause}" else "the read threw $thrown"
                End(verdictOf(failure), path, bytes, afterByte)
            }

        /** A FIN without close_notify is the session's truncation alone; a reset carries the transport's failure under it. */
        private fun verdictOf(failure: Throwable?): String {
            if (failure == null) return "close_notify"
            val transport =
                generateSequence(failure) { it.cause }.any {
                    it !is TlsException && it !is ClosedByteChannelException && it !is CancellationException
                }
            return if (transport) "reset" else "fin: $failure"
        }
    }
}

/** How long the server's read waits for more before it may send its byte (TlsCloseNotifyRuleTest.ServerRead). */
private val QUIET_BEFORE_SEND = 1.seconds
