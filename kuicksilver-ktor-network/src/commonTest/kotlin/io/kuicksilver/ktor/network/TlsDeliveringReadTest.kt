// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.connection
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.discard
import io.ktor.utils.io.peek
import io.ktor.utils.io.read
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readFully
import io.ktor.utils.io.readLine
import io.ktor.utils.io.readRemaining
import io.ktor.utils.io.writeFully
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TlsException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9846 section 6: only close_notify ends the data; a session that fails (here a record whose authentication tag was
 * flipped on the way, which the client fails with bad_record_mac) must never read as a clean end. [TlsSocket.openReadChannel]
 * keeps the plaintext received before the failure readable, then every ktor read helper throws the [TlsException]. Before,
 * the relay cancelled ktor's own channel: the bytes it held were dropped, and `readAvailable`/`read {}` answered -1, `peek`
 * and `readLine` null, `discard`/`copyTo` returned normally for a reader that came after the failure.
 *
 * Each helper is run twice: waiting in the read as the corrupted record arrives, and only after the relay ended on the
 * failure (the plaintext before it is read first then, from the failed channel).
 */
class TlsDeliveringReadTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_readAvailableWaitingAtTheFailureThrows(): Unit = helperFails(Helper.ReadAvailable, late = false)

    @Test fun negative_readAvailableAfterTheFailureThrows(): Unit = helperFails(Helper.ReadAvailable, late = true)

    @Test fun negative_readBlockWaitingAtTheFailureThrows(): Unit = helperFails(Helper.ReadBlock, late = false)

    @Test fun negative_readBlockAfterTheFailureThrows(): Unit = helperFails(Helper.ReadBlock, late = true)

    @Test fun negative_peekWaitingAtTheFailureThrows(): Unit = helperFails(Helper.Peek, late = false)

    @Test fun negative_peekAfterTheFailureThrows(): Unit = helperFails(Helper.Peek, late = true)

    @Test fun negative_discardWaitingAtTheFailureThrows(): Unit = helperFails(Helper.Discard, late = false)

    @Test fun negative_discardAfterTheFailureThrows(): Unit = helperFails(Helper.Discard, late = true)

    @Test fun negative_copyToWaitingAtTheFailureThrows(): Unit = helperFails(Helper.CopyTo, late = false)

    @Test fun negative_copyToAfterTheFailureThrows(): Unit = helperFails(Helper.CopyTo, late = true)

    @Test fun negative_copyToLimitWaitingAtTheFailureThrows(): Unit = helperFails(Helper.CopyToLimit, late = false)

    @Test fun negative_copyToLimitAfterTheFailureThrows(): Unit = helperFails(Helper.CopyToLimit, late = true)

    @Test fun negative_readRemainingWaitingAtTheFailureThrows(): Unit = helperFails(Helper.ReadRemaining, late = false)

    @Test fun negative_readRemainingAfterTheFailureThrows(): Unit = helperFails(Helper.ReadRemaining, late = true)

    @Test fun negative_readLineWaitingAtTheFailureThrows(): Unit = helperFails(Helper.ReadLine, late = false)

    @Test fun negative_readLineAfterTheFailureThrows(): Unit = helperFails(Helper.ReadLine, late = true)

    @Test fun negative_readBufferWaitingAtTheFailureThrows(): Unit = helperFails(Helper.ReadBuffer, late = false)

    @Test fun negative_readBufferAfterTheFailureThrows(): Unit = helperFails(Helper.ReadBuffer, late = true)

    /** [TlsSocket.connection]'s input is the same channel: a read after the failure throws there too. */
    @Test fun negative_connectionInputAfterTheFailureThrows(): Unit = helperFails(Helper.ReadAvailable, late = true, viaConnection = true)

    /** A late read through the public API, without a cast or an internal call, gets the failing channel. */
    @Test fun openReadChannelOnATlsSocketIsTheDeliveringChannel(): Unit =
        session { c, _ ->
            assertIs<DeliveringReadChannel>(c.openReadChannel(), "TlsSocket.openReadChannel")
        }

    /**
     * This side's abort ends the relay from another thread (`endRelay`): the plaintext the relay had delivered stays
     * readable, and the read past it throws the abort's LocalClose. Before, the channel was cancelled: the bytes were
     * dropped and a read that came after the abort got -1.
     */
    @Test fun negative_aReadAfterTheAbortGetsTheDeliveredBytesThenTheLocalClose(): Unit =
        session { c, s ->
            val relay = CompletableDeferred<Job>()
            c.afterReadRelayStartForTest = { relay.complete(it.job) }
            val r = c.openReadChannel()
            s.send(A)
            withTimeout(10.seconds) { r.awaitContent(A.size) }
            c.abort()
            withTimeout(10.seconds) { relay.await().join() }
            assertContentEquals(A, withTimeout(10.seconds) { ByteArray(A.size).also { r.readFully(it) } }, "the bytes before the abort")
            val failure = runCatching { withTimeout(10.seconds) { r.readAvailable(ByteArray(8), 0, 8) } }
            val thrown = failure.exceptionOrNull() ?: fail("a read after the abort returned ${failure.getOrNull()}")
            assertTrue(thrown !is CancellationException, "the read failed with $thrown")
            assertTrue(
                generateSequence(thrown) { it.cause }.any { it is ConnectionEndedException.LocalClose },
                "the read failed with the abort's LocalClose: $thrown",
            )
            assertTrue(!r.isClosedForRead, "a failed channel is not closed for read")
        }

    /**
     * The abort comes while the relay is busy (the server sends more than the channel holds and the client has not read
     * it yet): the relay, which may wait for room or be writing as the channel ends under it, must deliver only intact
     * plaintext, and every read past it throws the abort's LocalClose, never -1.
     */
    @Test fun negative_anAbortUnderABusyRelayDeliversThenThrows(): Unit =
        session { c, s ->
            val relay = CompletableDeferred<Job>()
            c.afterReadRelayStartForTest = { relay.complete(it.job) }
            val r = c.openReadChannel()
            val sent = 3 shl 20
            s.sendInBackground(ByteArray(sent) { (it % 251).toByte() })
            withTimeout(10.seconds) { r.awaitContent(1 shl 20) }
            c.abort()
            withTimeout(10.seconds) { relay.await().join() }
            val buf = ByteArray(64 shl 10)
            var got = 0
            val thrown =
                runCatching {
                    withTimeout(10.seconds) {
                        while (true) {
                            val n = r.readAvailable(buf, 0, buf.size)
                            if (n < 0) fail("a clean end after $got bytes of an aborted session")
                            for (i in 0 until n) assertTrue(buf[i] == ((got + i) % 251).toByte(), "byte ${got + i} intact")
                            got += n
                        }
                    }
                }.exceptionOrNull()
            assertTrue(got in (1 shl 20)..sent, "$got bytes delivered before the abort")
            assertTrue(
                generateSequence(thrown) { it.cause }.any { it is ConnectionEndedException.LocalClose },
                "the read past them failed with the abort's LocalClose: $thrown",
            )
        }

    /**
     * RFC 9846 section 6.1: a stream the peer ended with close_notify is complete. This side's close after it must not turn
     * that clean end into a failure, whether the bytes before it were read already ([readFirst]) or are still unread.
     */
    @Test fun aCloseAfterTheClosingNotifyKeepsTheCleanEnd(): Unit = cleanEndThenLocalEnd(End.Close, readFirst = false)

    @Test fun aCloseAfterTheClosingNotifyKeepsTheCleanEndOfAReadStream(): Unit = cleanEndThenLocalEnd(End.Close, readFirst = true)

    /** The same for an abort. */
    @Test fun anAbortAfterTheClosingNotifyKeepsTheCleanEnd(): Unit = cleanEndThenLocalEnd(End.Abort, readFirst = false)

    @Test fun anAbortAfterTheClosingNotifyKeepsTheCleanEndOfAReadStream(): Unit = cleanEndThenLocalEnd(End.Abort, readFirst = true)

    /** The same for a reset the write pump meets after the peer's close_notify (the peer reset the connection after it). */
    @Test fun aResetTheWritePumpMeetsAfterTheClosingNotifyKeepsTheCleanEnd(): Unit =
        cleanEndThenLocalEnd(End.ResetUnderTheWritePump, readFirst = false)

    @Test fun aResetTheWritePumpMeetsAfterTheClosingNotifyKeepsTheCleanEndOfAReadStream(): Unit =
        cleanEndThenLocalEnd(End.ResetUnderTheWritePump, readFirst = true)

    /**
     * ktor's own `openReadChannel` and `connection()` (a reference typed `Socket`) are refused: ktor's channel lets a failed
     * session pass for a clean end. The refusal names the way, and does not use up the socket's one read channel.
     */
    @Test fun negative_ktorsOpenReadChannelOnATlsSocketIsRefused(): Unit =
        session { c, _ ->
            val refused = assertFailsWith<IllegalStateException> { (c as Socket).openReadChannel() }
            assertTrue("TlsSocket.openReadChannel()" in refused.message.orEmpty(), "the refusal names the way: ${refused.message}")
            assertFailsWith<IllegalStateException> { (c as Socket).connection() }
            assertIs<DeliveringReadChannel>(c.openReadChannel(), "the socket's read channel is still there")
        }

    /** One read channel per socket: a second reader would split the plaintext between the two. */
    @Test fun negative_aSecondReadChannelIsRefused(): Unit =
        session { c, _ ->
            c.openReadChannel()
            assertFailsWith<IllegalStateException> { c.openReadChannel() }
            assertFailsWith<IllegalStateException> { (c as Socket).openReadChannel() }
            assertFailsWith<IllegalStateException> { c.connection() }
        }

    /**
     * The write pump meets the transport's failure while the application is behind with its reading: what the session's
     * input still holds, more than fits the application's channel, is read first, then the failure is thrown.
     */
    @Test fun whatTheSessionHoldsWhenAWriteFailsIsReadBeforeTheFailure(): Unit =
        heldThenTransportFailure(Meets.WritePump, TlsException.Protocol(null, "the transport failed", null))

    /** The same with the peer's close_notify among what the session held: the stream is complete. */
    @Test fun aStreamCompleteInTheSessionWhenAWriteFailsEndsCleanly(): Unit = heldThenTransportFailure(Meets.WritePump, null)

    /** The same when no write of the application's meets the failure: on Kotlin/Native the TCP socket's job fails with it. */
    @Test fun whatTheSessionHoldsWhenTheTcpSocketFailsIsReadBeforeTheFailure(): Unit =
        heldThenTransportFailure(Meets.TcpSocket, TlsException.Protocol(null, "the transport failed", null))

    /**
     * End to end, with the session's own input under the relay: the application has read nothing and the server's writes
     * wait, so the application's channel and the session's input, 1 MiB each, are full when a write meets the peer's
     * reset. Both are read, then the failure.
     */
    @Test fun allTheSessionDecryptedIsReadBeforeTheFailureOfAWrite(): Unit =
        session { c, s ->
            val r = c.openReadChannel()
            s.fill(this, c)
            s.resetTransport()
            val w = c.openWriteChannel(autoFlush = true)
            val chunk = ByteArray(64 shl 10)
            val wrote = runCatching { withTimeout(20.seconds) { while (true) w.writeFully(chunk, 0, chunk.size) } }
            assertTrue(wrote.exceptionOrNull() !is kotlinx.coroutines.TimeoutCancellationException, "the write met the reset")
            var read = 0
            val end =
                runCatching {
                    withTimeout(20.seconds) {
                        while (true) {
                            val n = r.readAvailable(chunk, 0, chunk.size)
                            check(n >= 0) { "a clean end" }
                            for (i in 0 until n) assertEquals(FILL, chunk[i])
                            read += n
                        }
                    }
                }.exceptionOrNull()
            assertTrue(read >= 2 shl 20, "$read bytes read of the 2 MiB decrypted at least")
            assertTrue(generateSequence(end) { it.cause }.any { it is TlsException }, "then the failure: $end")
        }

    private enum class Meets { WritePump, TcpSocket }

    /** [end] null: the held input ends cleanly. */
    private fun heldThenTransportFailure(
        meets: Meets,
        end: TlsException?,
    ): Unit =
        session { c, s ->
            lateinit var source: DeliveringReadChannel
            val held = ByteArray(4 shl 20) { (it % 251).toByte() }
            val input = ByteChannel()
            c.relaySourceForTest = DeliveringReadChannel(input).also { source = it }
            val relay = CompletableDeferred<Job>()
            c.afterReadRelayStartForTest = { relay.complete(it.job) }
            val r = c.openReadChannel()
            // a full application's channel, whose relay waits for room, then the rest and the end, as the session's reader
            // pump leaves them
            for (mib in 1..2) {
                hold(input, held, (mib - 1) shl 20, mib shl 20)
                withTimeout(10.seconds) { r.awaitContent(mib shl 20) }
            }
            hold(input, held, 2 shl 20, held.size)
            if (end == null) input.close() else source.failAfterBuffered(end)
            s.resetTransport()
            when (meets) {
                Meets.WritePump -> {
                    val w = c.openWriteChannel(autoFlush = true)
                    val chunk = ByteArray(64 shl 10)
                    val wrote = runCatching { withTimeout(20.seconds) { while (true) w.writeFully(chunk, 0, chunk.size) } }
                    assertTrue(wrote.exceptionOrNull() !is kotlinx.coroutines.TimeoutCancellationException, "the write met the reset")
                }

                Meets.TcpSocket -> {
                    val chunk = ByteArray(64 shl 10)
                    val wrote = runCatching { withTimeout(20.seconds) { while (true) c.tls.output.writeFully(chunk, 0, chunk.size) } }
                    assertTrue(wrote.exceptionOrNull() !is kotlinx.coroutines.TimeoutCancellationException, "the write met the reset")
                }
            }
            if (meets == Meets.WritePump) {
                // everything is released, although the application has read nothing yet
                withTimeout(20.seconds) { relay.await().join() }
                withTimeout(20.seconds) { c.socketContext.join() }
            }
            assertContentEquals(held, withTimeout(10.seconds) { ByteArray(held.size).also { r.readFully(it) } }, "what was held")
            val past = runCatching { withTimeout(10.seconds) { r.readAvailable(ByteArray(8), 0, 8) } }
            if (end == null) {
                assertEquals(-1, past.getOrElse { fail("a complete stream ended with $it") })
                assertNull(r.closedCause, "no failure after the clean end")
            } else {
                val thrown = past.exceptionOrNull() ?: fail("a clean end after a failed transport: ${past.getOrNull()}")
                assertTrue(generateSequence(thrown) { it.cause }.any { it is TlsException }, "the session's failure: $thrown")
                assertTrue(!r.isClosedForRead, "a failed channel is not closed for read")
            }
        }

    /** This side's abort does not wait for a session's input that has not ended yet. */
    @Test fun negative_anAbortAfterTheTransportFailedEndsTheReadAtOnce(): Unit =
        session { c, s ->
            val source = ByteChannel()
            c.relaySourceForTest = source
            val relay = CompletableDeferred<Job>()
            c.afterReadRelayStartForTest = { relay.complete(it.job) }
            val r = c.openReadChannel()
            source.writeFully(A)
            source.flush()
            withTimeout(10.seconds) { r.awaitContent(A.size) }
            s.resetTransport()
            val w = c.openWriteChannel(autoFlush = true)
            val chunk = ByteArray(64 shl 10)
            runCatching { withTimeout(20.seconds) { while (true) w.writeFully(chunk, 0, chunk.size) } }
            c.abort()
            withTimeout(10.seconds) { relay.await().join() }
            assertContentEquals(A, withTimeout(10.seconds) { ByteArray(A.size).also { r.readFully(it) } }, "the bytes before")
            assertTrue(runCatching { r.readAvailable(ByteArray(8), 0, 8) }.isFailure, "a read past the abort")
            withTimeout(20.seconds) { c.socketContext.join() }
        }

    /** Puts the bytes of [held] in [input] without waiting for room. */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    private fun hold(
        input: ByteChannel,
        held: ByteArray,
        from: Int,
        to: Int,
    ) {
        input.writeBuffer.write(held, from, to)
        input.flushWriteBuffer()
    }

    private enum class End { Close, Abort, ResetUnderTheWritePump }

    private fun cleanEndThenLocalEnd(
        end: End,
        readFirst: Boolean,
    ): Unit =
        session { c, s ->
            val relay = CompletableDeferred<Job>()
            c.afterReadRelayStartForTest = { relay.complete(it.job) }
            val r = c.openReadChannel()
            s.send(A)
            if (readFirst) assertContentEquals(A, withTimeout(10.seconds) { ByteArray(A.size).also { r.readFully(it) } })
            s.closeNotify()
            withTimeout(10.seconds) { relay.await().join() }
            when (end) {
                End.Close -> {
                    c.close()
                    withTimeout(20.seconds) { c.socketContext.join() }
                }

                End.Abort -> {
                    c.abort()
                    withTimeout(20.seconds) { c.socketContext.join() }
                }

                End.ResetUnderTheWritePump -> {
                    s.resetTransport()
                    val w = c.openWriteChannel(autoFlush = true)
                    val chunk = ByteArray(64 shl 10)
                    val wrote = runCatching { withTimeout(20.seconds) { while (true) w.writeFully(chunk, 0, chunk.size) } }
                    assertTrue(wrote.exceptionOrNull() !is kotlinx.coroutines.TimeoutCancellationException, "the write met the reset")
                }
            }
            if (!readFirst) assertContentEquals(A, withTimeout(10.seconds) { ByteArray(A.size).also { r.readFully(it) } })
            val n = runCatching { withTimeout(10.seconds) { r.readAvailable(ByteArray(8), 0, 8) } }
            assertEquals(-1, n.getOrElse { fail("a read after the peer's close_notify and a $end threw $it") }, "the clean end")
            assertTrue(r.isClosedForRead, "closed for read after close_notify")
            assertNull(r.closedCause, "no failure after close_notify")
        }

    private enum class Helper { ReadAvailable, ReadBlock, Peek, Discard, CopyTo, CopyToLimit, ReadRemaining, ReadLine, ReadBuffer }

    /** Runs [helper] on [r]; returns what it returned (a clean end) or throws what it threw. */
    @Suppress("DEPRECATION")
    private suspend fun readWith(
        helper: Helper,
        r: ByteReadChannel,
    ): Any? =
        when (helper) {
            Helper.ReadAvailable -> {
                r.readAvailable(ByteArray(64), 0, 64)
            }

            Helper.ReadBlock -> {
                r.read { _, start, end -> end - start }
            }

            Helper.Peek -> {
                r.peek(1)
            }

            Helper.Discard -> {
                r.discard()
            }

            Helper.CopyTo -> {
                copyInto { dst -> r.copyTo(dst) }
            }

            Helper.CopyToLimit -> {
                copyInto { dst -> r.copyTo(dst, 1L shl 20) }
            }

            Helper.ReadRemaining -> {
                r.readRemaining()
            }

            Helper.ReadLine -> {
                r.readLine()
            }

            Helper.ReadBuffer -> {
                r.readBuffer()
            }
        }

    /** A copy into a channel of its own, which must fail with the source (ktor's `copyTo` closes it with what it caught). */
    private suspend fun copyInto(copy: suspend (ByteChannel) -> Long): Long {
        val dst = ByteChannel()
        try {
            return copy(dst)
        } catch (e: Throwable) {
            assertNotNull(dst.closedCause, "the copy's destination failed with its source")
            throw e
        }
    }

    /**
     * The server sends [A]; the client reads it (or, [late], only waits for it to arrive), then the server sends a record
     * whose tag is flipped. Waiting: [helper] runs, undispatched, so it waits in the channel before the corrupted record
     * goes out. [late]: the relay ends on the failure first, then [A] is read from the failed channel and [helper] runs.
     */
    private fun helperFails(
        helper: Helper,
        late: Boolean,
        viaConnection: Boolean = false,
    ): Unit =
        session { c, s ->
            val relay = CompletableDeferred<Job>()
            c.afterReadRelayStartForTest = { relay.complete(it.job) }
            val r = if (viaConnection) c.connection().input else c.openReadChannel()
            s.send(A)
            val outcome: Result<Any?>
            if (late) {
                withTimeout(10.seconds) { r.awaitContent(A.size) }
                s.sendCorrupted()
                withTimeout(10.seconds) { relay.await().join() }
                assertContentEquals(A, withTimeout(10.seconds) { ByteArray(A.size).also { r.readFully(it) } }, "the bytes before")
                outcome = runCatching { withTimeout(10.seconds) { readWith(helper, r) } }
            } else {
                assertContentEquals(A, withTimeout(10.seconds) { ByteArray(A.size).also { r.readFully(it) } }, "the bytes before")
                // undispatched: the helper runs here until it waits for content, before the corrupted record is sent
                val read = async(start = CoroutineStart.UNDISPATCHED) { runCatching { readWith(helper, r) } }
                assertTrue(!read.isCompleted, "$helper waits for content")
                s.sendCorrupted()
                outcome = withTimeout(10.seconds) { read.await() }
            }
            val thrown = outcome.exceptionOrNull() ?: fail("$helper after the failure ended cleanly: ${outcome.getOrNull()}")
            assertTrue(thrown !is CancellationException, "$helper failed with $thrown")
            assertTrue(
                generateSequence(thrown) { it.cause }.any { it is TlsException },
                "$helper failed with the session's TLS failure: $thrown",
            )
            assertTrue(!r.isClosedForRead, "a failed channel is not closed for read")
            assertTrue(generateSequence(r.closedCause) { it.cause }.any { it is TlsException }, "closedCause: ${r.closedCause}")
            // and once more: a second read past the failure throws it again, never -1
            val again = runCatching { withTimeout(10.seconds) { r.readAvailable(ByteArray(1), 0, 1) } }
            assertTrue(again.isFailure, "a second read after the failure returned ${again.getOrNull()}")
        }

    /** A client [TlsSocket] connected to a [CorruptingServer], both past their handshakes. */
    private fun session(block: suspend CoroutineScope.(TlsSocket, CorruptingServer) -> Unit): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val listener = bindTcp(selector, "127.0.0.1", 0)
                val port = (listener.localAddress as InetSocketAddress).port
                val ready = CompletableDeferred<CorruptingServer>()
                // the server's coroutines live outside this test's scope, which would wait for them; the end cancels them
                val serverScope = CoroutineScope(Dispatchers.IO + Job())
                serverScope.launch {
                    val accepted = CorruptingServer(listener.accept(), serverScope)
                    if (!ready.complete(accepted)) accepted.closeSocket()
                }
                var server: CorruptingServer? = null
                val c = withTimeout(20.seconds) { connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(clientConfig()) }
                try {
                    val s = withTimeout(20.seconds) { ready.await() }
                    server = s
                    withTimeout(20.seconds) { s.tls.await() }
                    block(c, s)
                } finally {
                    c.abort()
                    server?.tls?.takeIf { it.isCompleted && !it.isCancelled }?.let { d -> runCatching { d.await().close() } }
                    serverScope.cancel()
                    if (!ready.completeExceptionally(CancellationException("the test ended"))) ready.await().closeSocket()
                    listener.close()
                }
            } finally {
                selector.close()
            }
        }

    /**
     * A TLS server whose transport flips the last byte of the one record of [B] ([sendCorrupted]): inside its
     * authentication tag, so the client fails it with bad_record_mac. Records are told apart by their length, so the
     * plaintext sent before ([A]) and the handshake go out intact however the writes are cut.
     */
    private class CorruptingServer(
        private val socket: Socket,
        private val scope: CoroutineScope,
    ) {
        private val rawIn = socket.openReadChannel()
        private val rawOut = socket.openWriteChannel(autoFlush = true)
        private val out = ByteChannel()

        @kotlin.concurrent.Volatile private var armed = false
        val tls = scope.async { TlsConnection.server(rawIn, out, serverConfig()) }

        init {
            scope.launch {
                runCatching { forward() }
                runCatching { rawOut.flushAndClose() }
            }
        }

        private suspend fun forward() {
            val header = ByteArray(5)
            while (true) {
                out.readFully(header)
                val len = ((header[3].toInt() and 0xff) shl 8) or (header[4].toInt() and 0xff)
                val body = ByteArray(len)
                out.readFully(body)
                if (armed && len >= B.size) {
                    armed = false
                    body[len - 1] = (body[len - 1].toInt() xor 1).toByte()
                }
                rawOut.writeFully(header)
                rawOut.writeFully(body)
                rawOut.flush()
            }
        }

        /** Sends [bytes] intact. */
        suspend fun send(bytes: ByteArray) {
            val t = tls.await()
            t.output.writeFully(bytes)
            t.output.flush()
        }

        /** Sends [FILL] until its writes wait for [client], which reads nothing. */
        suspend fun fill(
            test: CoroutineScope,
            client: TlsSocket,
        ) {
            test.fillUntilStuck(tls.await().output, FILL) { kernelBufferBytes(socket, client) }
        }

        /** Ends the session's output with close_notify. */
        suspend fun closeNotify() {
            tls.await().output.flushAndClose()
        }

        /** Resets the transport (after [closeNotify]: the client's next writes meet the reset). */
        fun resetTransport() = socket.abort()

        /** Sends [bytes] without waiting for the peer to take them (the test's end fails the write). */
        fun sendInBackground(bytes: ByteArray) {
            scope.launch { runCatching { send(bytes) } }
        }

        /** Sends [B] in one record, corrupted on the way. */
        suspend fun sendCorrupted() {
            armed = true
            val t = tls.await()
            t.output.writeFully(B)
            t.output.flush()
        }

        fun closeSocket() = socket.close()
    }

    private companion object {
        const val FILL: Byte = 7

        /** The plaintext before the failure: no line end, so a line reader waits past it. */
        val A = ByteArray(100) { 'a'.code.toByte() }

        /** The record that fails: longer than any the session sends otherwise past the handshake (tickets, [A]). */
        val B = ByteArray(4000) { 'b'.code.toByte() }
    }
}
