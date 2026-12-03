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
     * ([ServerRead] with sendAfterQuiet) the end is the reset that answers it. It shows what the byte does when a reset is
     * lost; it does not show that CI 10 and CI 14 lost one (the failure states print the kernel's view for that).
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
            val read = ServerRead(sendAfterQuiet = true)
            val srv =
                LoopbackServer.start { s ->
                    accepted.complete(s)
                    readOn.await()
                    seen.complete(read.run(s.openReadChannel()) { sendOne(s) })
                }
            try {
                val c = withTimeout(20.seconds) { srv.client() }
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
     * waits for it to pass. Then the server reads to the end of the client's stream, which must be a reset its read loop
     * saw by itself (the server sends nothing). When no end comes in 30 s, the failure says what the kernel and both
     * sockets show, then has the server send one byte and says what that brought: which side kept the end.
     * [resetLost]: through [ResetLosingRelay], with the server's byte after a quiet second (a model, see its test).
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
            val read = ServerRead(sendAfterQuiet = resetLost)
            val srv =
                LoopbackServer.start { s ->
                    accepted.complete(s)
                    readOn.await()
                    seen.complete(read.run(s.openReadChannel()) { sendOne(s) })
                }
            val relay = if (resetLost) ResetLosingRelay.start(srv.port) else null
            val scope = Job()
            try {
                val c = withTimeout(20.seconds) { relay?.client(clientConfig(), scope) ?: srv.client(context = scope) }
                try {
                    c.closeTimeout = bound
                    val s = withTimeout(20.seconds) { accepted.await() }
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
                    assertEquals("reset", end.verdict, "how the client's stream ended (${end.path}, ${end.bytes} bytes read)")
                    if (relay == null) {
                        assertFalse(end.afterByte, "the server's read loop saw the reset by itself (${end.path})")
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
     * The failure for a server that saw no end in 30 s: both sockets' state (the kernel's TCP state of each descriptor
     * where the platform tells it, the JVM channel's open and registered state), what the server read; then the server
     * sends one byte, and the message says how the write went and what end, if any, came after it, with the state again.
     */
    private suspend fun noEnd(
        c: TlsSocket,
        s: TlsSocket,
        read: ServerRead,
        seen: CompletableDeferred<ServerRead.End>,
    ): String {
        val before = "client ${rawStateForTest(c)}; server ${rawStateForTest(s)}; the server read ${read.bytes} bytes"
        read.sendNow.complete(Unit)
        val wrote = withTimeoutOrNull(5.seconds) { read.byteSent.await() } ?: "no answer from the write in 5 s"
        val after = withTimeoutOrNull(5.seconds) { seen.await() }?.toString() ?: "none in 5 s"
        return "no end of the client's stream in 30 s: $before. Then the server's byte: $wrote; the end after it: $after; " +
            "client ${rawStateForTest(c)}; server ${rawStateForTest(s)}"
    }

    /** Writes one byte to the client ([endOf]'s byte). */
    private suspend fun sendOne(s: TlsSocket) {
        val w = s.openWriteChannel(autoFlush = true)
        w.writeFully(ByteArray(1))
        w.flush()
    }

    /**
     * The server's read of the client's stream to its end. [End.verdict]: "close_notify" (a clean end), "reset" (the
     * transport failed), or "fin: <failure>" (a truncation); [End.path]: how the read got there (a -1 and the channel's
     * cause, or the exception the read threw). The server sends one byte to the client ([byteSent] says how the write went)
     * when [sendNow] completes, or, with [sendAfterQuiet], once nothing came for a second: a host answers a segment for a
     * connection it no longer has with a reset (RFC 9293 section 3.10.7.1). [End.afterByte] says whether the end came after
     * the byte was asked for: a reset the read loop saw by itself comes before it.
     */
    private class ServerRead(
        private val sendAfterQuiet: Boolean,
    ) {
        data class End(
            val verdict: String,
            val path: String,
            val bytes: Long,
            val afterByte: Boolean,
        )

        @Volatile var bytes = 0L
            private set
        val sendNow = CompletableDeferred<Unit>()
        val byteSent = CompletableDeferred<String>()

        suspend fun run(
            r: ByteReadChannel,
            sendOne: suspend () -> Unit,
        ): End =
            coroutineScope {
                val sender =
                    launch {
                        sendNow.await()
                        try {
                            sendOne()
                            byteSent.complete("written")
                        } catch (e: Throwable) {
                            byteSent.complete("failed: $e")
                        } finally {
                            byteSent.complete("the read ended before the write returned")
                        }
                    }
                val buf = ByteArray(64 shl 10)
                var minusOne = false
                val thrown =
                    runCatching {
                        while (true) {
                            val n =
                                if (sendAfterQuiet && !sendNow.isCompleted) {
                                    withTimeoutOrNull(QUIET_BEFORE_SEND) { r.readAvailable(buf, 0, buf.size) }
                                } else {
                                    r.readAvailable(buf, 0, buf.size)
                                }
                            if (n == null) {
                                sendNow.complete(Unit)
                            } else if (n < 0) {
                                minusOne = true
                                break
                            } else {
                                bytes += n
                            }
                        }
                    }.exceptionOrNull()
                val afterByte = sendNow.isCompleted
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

/** How long the server's read waits for more before it sends its byte, with sendAfterQuiet (TlsCloseNotifyRuleTest.ServerRead). */
private val QUIET_BEFORE_SEND = 1.seconds
