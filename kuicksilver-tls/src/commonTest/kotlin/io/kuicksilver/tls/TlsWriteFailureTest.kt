// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Source
import kotlin.concurrent.Volatile
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * What a failure of the transport, or of the application's output, does to an established connection: whatever its type,
 * also a [CancellationException] that is not the connection's own (the transport's owner was cancelled), it fails
 * [TlsConnection.input] and [TlsConnection.output]; and the plaintext received before it stays readable.
 */
class TlsWriteFailureTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun closeCaches() = caches.close()

    private fun withPair(
        pair: ChannelPair = ChannelPair(),
        block: suspend CoroutineScope.(TlsConnection, TlsConnection) -> Unit,
    ): Unit =
        runBlocking {
            val (cd, sd) = connect(TcpFixtures.client(), TcpFixtures.server(), pair, caches.new())
            val c = withTimeout(20.seconds) { cd.await() }
            val s = withTimeout(20.seconds) { sd.await() }
            try {
                // a byte each way: what came before it (the server's tickets) was read, and its drain asked for, first
                s.output.writeFully(byteArrayOf(1))
                withTimeout(10.seconds) { c.input.readExactly(1) }
                c.output.writeFully(byteArrayOf(1))
                withTimeout(10.seconds) { s.input.readExactly(1) }
                // and once the drainers and the writers have done that, no pump writes to a transport before a test makes it
                withTimeout(10.seconds) {
                    for (t in listOf(c, s)) while (!t.drainerIdleForTest || t.plaintextSent < 1) yield()
                }
                block(c, s)
            } finally {
                c.close()
                s.close()
            }
        }

    /** [block] fails, and not for want of an answer: the [TlsException] behind its failure. */
    private suspend fun tlsFailureOf(block: suspend () -> Unit): TlsException {
        val e = assertFails { withTimeout(10.seconds) { block() } }
        assertTrue(e !is TimeoutCancellationException, "nothing failed the channel: $e")
        assertTrue(e !is CancellationException, "a caller nobody cancelled got a cancellation: $e")
        return assertIs(generateSequence(e) { it.cause }.firstOrNull { it is TlsException }, "no TlsException behind $e")
    }

    private fun Throwable.hasCause(marker: Throwable) = generateSequence(this) { it.cause }.any { it.message == marker.message }

    /** The writer pump of [c] meets a failed transport: with a byte, whose own write may fail with it. */
    private suspend fun failWrite(c: TlsConnection) {
        runCatching { c.output.writeFully(byteArrayOf(1)) }
        withTimeout(10.seconds) { while (!c.output.isClosedForWrite) yield() }
    }

    private val ownerCancelled = CancellationException("the transport's owner was cancelled (marker)")

    // ---- a cancellation that is not the connection's own ----

    /** The writer pump meets it: a writer of a long body gets the failure instead of waiting on a full buffer for good. */
    @Test fun negative_aCancelledTransportOutputFailsTheOutput() {
        val pair = ChannelPair()
        withPair(pair) { c, _ ->
            pair.clientOut.cancel(ownerCancelled)
            val e =
                tlsFailureOf {
                    repeat(5) {
                        c.output.writeFully(ByteArray(1 shl 20))
                        c.output.flush()
                    }
                }
            assertTrue(e.hasCause(ownerCancelled), "the cause chain of $e")
            tlsFailureOf { c.input.awaitContent() }
        }
    }

    /** The drainer pump meets it first (the server's KeyUpdate asks for a drain while the application is silent). */
    @Test fun negative_aCancelledTransportOutputMetByTheDrainerFailsBothChannels() {
        val pair = ChannelPair()
        withPair(pair) { c, s ->
            pair.clientOut.cancel(ownerCancelled)
            s.keyUpdate(requestPeer = true)
            s.output.writeFully(ByteArray(8) { it.toByte() })
            s.output.flush()
            withTimeout(10.seconds) { while (!c.output.isClosedForWrite) yield() }
            assertContentEquals(ByteArray(8) { it.toByte() }, withTimeout(10.seconds) { c.input.readExactly(8) })
            tlsFailureOf { c.input.awaitContent() }
        }
    }

    /** The reader pump meets it: the input fails as at any other end, never with a cancellation its reader did not have. */
    @Test fun negative_aCancelledTransportInputFailsTheInputWithATlsException() {
        val pair = ChannelPair()
        withPair(pair) { c, _ ->
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { c.input.awaitContent() } }
            pair.clientIn.cancel(ownerCancelled)
            withTimeout(10.seconds) { waiting.await() }
            tlsFailureOf { c.input.awaitContent() }
        }
    }

    /** The application cuts its own stream as [TlsConnection.output] says, with a plain cancellation: the connection fails. */
    @Test fun negative_anOutputCancelledWithACancellationFailsTheConnection() =
        withPair { c, _ ->
            c.output.cancel(CancellationException("the stream was cut", CancellationException("job")))
            tlsFailureOf { c.input.awaitContent() }
            assertTrue(c.abortOutput(broken), "close_notify left")
        }

    /** The same during the handshake: a [TlsException], not a cancellation the caller did not have. */
    @Test fun negative_aTransportCancelledDuringTheHandshakeIsATlsFailure(): Unit =
        runBlocking {
            for (role in TlsRole.entries) {
                for (writeSide in listOf(false, true)) {
                    val transportIn = ByteChannel(autoFlush = true)
                    val transportOut = ByteChannel(autoFlush = true)
                    if (writeSide) transportOut.cancel(ownerCancelled)
                    val handshake =
                        async(start = CoroutineStart.UNDISPATCHED) {
                            runCatching {
                                if (role == TlsRole.Client) {
                                    TlsConnection.client(transportIn, transportOut, TcpFixtures.client())
                                } else {
                                    TlsConnection.server(transportIn, transportOut, TcpFixtures.server())
                                }
                            }
                        }
                    // the client's ClientHello is out, or the server waits for it: the read is under way
                    transportIn.cancel(ownerCancelled)
                    val e = withTimeout(10.seconds) { handshake.await() }.exceptionOrNull()
                    assertIs<TlsException>(e, "$role, write side $writeSide")
                }
            }
        }

    /**
     * One job is the parent of the transport and of the connection, and its cancellation reaches the transport first, as a
     * socket's coroutines: that is the connection's own cancellation, and the channels fail with it.
     */
    @Test fun aCancelledCommonParentStaysACancellation(): Unit =
        runBlocking {
            repeat(30) { round ->
                val pair = ChannelPair()
                val parent = Job()
                launch(parent + Dispatchers.Unconfined) {
                    try {
                        awaitCancellation()
                    } catch (e: CancellationException) {
                        pair.clientOut.cancel(CancellationException("the socket was cancelled", e))
                        pair.clientIn.cancel(CancellationException("the socket was cancelled", e))
                    }
                }
                val cache = caches.new()
                val cd =
                    async(Dispatchers.Default) {
                        TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client(), parent, cache)
                    }
                val sd = async(Dispatchers.Default) { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) }
                val c = withTimeout(20.seconds) { cd.await() }
                val s = withTimeout(20.seconds) { sd.await() }
                try {
                    parent.cancel()
                    withTimeout(10.seconds) { while (c.input.closedCause == null) yield() }
                    assertIs<CancellationException>(c.input.closedCause, "round $round")
                    withTimeout(10.seconds) { while (!c.output.isClosedForWrite) yield() }
                    assertIs<CancellationException>(c.output.closedCause, "round $round")
                } finally {
                    c.close()
                    s.close()
                }
            }
        }

    // ---- the plaintext received before a write failure ----

    private val broken = IOException("broken pipe (marker)")

    /**
     * The peer answers early and the transport's write side fails under the body still being written: the answer, decrypted
     * and not read yet, is delivered, then the failure.
     */
    @Test fun negative_plaintextReceivedBeforeAFailedWriteIsDelivered() {
        val pair = ChannelPair()
        withPair(pair) { c, s ->
            val early = ByteArray(100) { it.toByte() }
            s.output.writeFully(early)
            s.output.flush()
            assertTrue(withTimeout(10.seconds) { c.input.awaitContent(early.size) })
            pair.clientOut.cancel(broken)
            failWrite(c)
            assertContentEquals(early, withTimeout(10.seconds) { c.input.readExactly(early.size) })
            assertTrue(tlsFailureOf { c.input.awaitContent() }.hasCause(broken))
            assertEquals(false, c.input.isClosedForRead, "a failed session never looks complete")
        }
    }

    /** The same when the drainer pump meets the failure: a KeyUpdate that came with the answer asks for a drain. */
    @Test fun negative_plaintextReceivedBeforeAFailedDrainIsDelivered() {
        val pair = ChannelPair()
        withPair(pair) { c, s ->
            pair.clientOut.cancel(broken)
            s.keyUpdate(requestPeer = true)
            val answer = ByteArray(100) { (it * 3).toByte() }
            s.output.writeFully(answer)
            s.output.flush()
            withTimeout(10.seconds) { while (!c.output.isClosedForWrite) yield() }
            assertContentEquals(answer, withTimeout(10.seconds) { c.input.readExactly(answer.size) })
            assertTrue(tlsFailureOf { c.input.awaitContent() }.hasCause(broken))
        }
    }

    /**
     * An answer longer than the input holds, the rest of it still ciphertext in the transport as the write fails, with the
     * peer's close_notify behind it: all of it is delivered, and its end is the clean end the peer sent.
     */
    @Test fun whatTheTransportStillHoldsIsReadAfterAFailedWrite() {
        val pair = ChannelPair()
        withPair(pair) { c, s ->
            val answer = ByteArray(3 shl 19) { (it * 7 + (it shr 13)).toByte() }
            s.output.writeFully(answer)
            s.output.flushAndClose()
            withTimeout(20.seconds) { while (!s.closeNotifySent) yield() }
            pair.clientOut.cancel(broken)
            failWrite(c)
            assertContentEquals(answer, withTimeout(20.seconds) { c.input.readExactly(answer.size) })
            assertEquals(-1, withTimeout(10.seconds) { c.input.readAvailable(ByteArray(1), 0, 1) })
            assertNull(c.input.closedCause, "the peer ended its stream")
        }
    }

    /** A failed write ends an input nothing arrives on: the reader pump does not wait for a peer that stays silent. */
    @Test fun negative_aFailedWriteEndsAnIdleInput() {
        val pair = ChannelPair()
        withPair(pair) { c, _ ->
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { c.input.awaitContent() } }
            pair.clientOut.cancel(broken)
            failWrite(c)
            assertTrue(assertIs<Throwable>(withTimeout(10.seconds) { waiting.await() }.exceptionOrNull()).hasCause(broken))
        }
    }

    /** [n] bytes [from] wrote and its transport has: more than the peer's input holds, the rest waits as ciphertext. */
    private suspend fun fill(
        from: TlsConnection,
        n: Int = 3 shl 19,
    ): ByteArray {
        val sent = ByteArray(n) { (it * 11 + (it shr 12)).toByte() }
        from.output.writeFully(sent)
        withTimeout(10.seconds) { while (from.plaintextSent < 1L + n) yield() } // 1: withPair's byte
        return sent
    }

    /** What [t]'s input still gives (a prefix of [sent]), and the failure it ends with. */
    private suspend fun readToTheFailure(
        t: TlsConnection,
        sent: ByteArray,
    ): Pair<Int, Throwable> {
        var got = 0
        val e =
            assertFails {
                withTimeout(20.seconds) {
                    while (true) {
                        val piece = t.input.readExactly(1024)
                        assertContentEquals(sent.copyOfRange(got, got + piece.size), piece)
                        got += piece.size
                    }
                }
            }
        assertTrue(e !is TimeoutCancellationException, "the input did not end")
        return got to e
    }

    /**
     * The application cancels its output while the transport still holds the peer's records. A TLS 1.3 server ends the
     * session with its alert, so nothing more is read (RFC 9846 section 6.2); the input ends with the application's failure
     * all the same, after what was decrypted before.
     */
    @Test fun negative_anOutputCancelledUnderHeldInputEndsTheInputWithItsCause() =
        withPair { c, s ->
            val sent = fill(c)
            withTimeout(10.seconds) { s.input.awaitContent() } // decrypted before the alert, which ends the reading
            s.output.cancel(broken)
            withTimeout(10.seconds) { while (!s.alertSent) yield() }
            val (got, e) = readToTheFailure(s, sent)
            assertTrue(e.hasCause(broken), "after $got bytes: $e")
            assertTrue(got > 0, "what the input held was dropped")
            c.assertRefusedWith(80)
        }

    /** The same on a TLS 1.3 client, which ends with close_notify: that closes its own direction, and it reads what the transport holds. */
    @Test fun aClientsOutputCancelledUnderHeldInputReadsWhatIsHeld() =
        withPair { c, s ->
            val sent = fill(s)
            c.output.cancel(broken)
            val (got, e) = readToTheFailure(c, sent)
            assertTrue(e.hasCause(broken), "after $got bytes: $e")
            assertEquals(sent.size, got)
            assertTrue(c.abortOutput(broken), "close_notify left")
        }

    /** A transport output whose flush waits and then fails with [failure], once [held]. */
    @OptIn(InternalAPI::class)
    private class FailingOutput(
        private val inner: ByteWriteChannel,
    ) : ByteWriteChannel by inner {
        @Volatile var held = false
        val waiting = CompletableDeferred<Unit>()
        val failure = CompletableDeferred<Throwable>()

        /** A flush that waited was cancelled: its session gave up on the transport. */
        @Volatile var givenUp = false

        override suspend fun flush() {
            if (held) {
                waiting.complete(Unit)
                try {
                    throw failure.await()
                } catch (e: CancellationException) {
                    givenUp = true
                    throw e
                }
            }
            inner.flush()
        }
    }

    /** A transport that takes nothing: a TLS 1.3 client's close_notify does not leave, and the abort says so at its bound. */
    @Test fun negative_aFailedOutputOverAFullTransportIsBounded() {
        val pair =
            object : ChannelPair() {
                val out = FailingOutput(super.clientOut)
                override val clientOut: ByteWriteChannel get() = out
            }
        withPair(pair) { c, _ ->
            pair.out.held = true
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { c.input.awaitContent() } }
            runTest {
                assertEquals(false, c.abortOutput(broken, 1.seconds))
                assertEquals(1_000, testScheduler.currentTime, "the abort waits its bound")
            }
            assertEquals(false, c.mayEndTransport, "a FIN would follow neither an alert nor close_notify")
            assertTrue(assertIs<Throwable>(withTimeout(10.seconds) { waiting.await() }.exceptionOrNull()).hasCause(broken))
            assertEquals(false, pair.out.givenUp, "the input waited for the transport")
            pair.out.failure.complete(broken)
        }
    }

    /** A server whose transport fails under the drainer pump can send no alert: it does not end the session its input still needs. */
    @Test fun negative_whatAServerReceivedBeforeAFailedDrainIsDelivered() {
        val pair =
            object : ChannelPair() {
                val out = FailingOutput(super.serverOut)
                override val serverOut: ByteWriteChannel get() = out
            }
        withPair(pair) { c, s ->
            pair.out.held = true
            c.keyUpdate(requestPeer = true) // goes out with the first bytes: the drainer has to answer it
            val sent = fill(c)
            withTimeout(10.seconds) { pair.out.waiting.await() }
            pair.out.failure.complete(broken)
            withTimeout(10.seconds) { while (!s.output.isClosedForWrite) yield() }
            assertEquals(false, s.abortOutput(broken), "an alert was counted as sent") // returns once the writer pump ended
            val (got, e) = readToTheFailure(s, sent)
            assertTrue(e.hasCause(broken), "after $got bytes: $e")
            assertEquals(sent.size, got)
        }
    }

    /** The client's transport input: what the server writes, until [loaded] takes its place, more than any transport holds. */
    @OptIn(InternalAPI::class)
    private class LoadedPair : ChannelPair() {
        @Volatile var loaded: Buffer? = null

        override val clientIn: ByteReadChannel =
            super.clientIn.let { inner ->
                object : ByteReadChannel by inner {
                    override val readBuffer: Source get() = loaded ?: inner.readBuffer

                    override suspend fun awaitContent(min: Int): Boolean = loaded != null || inner.awaitContent(min)
                }
            }
    }

    /** A peer that never stops sending does not keep the input of a failed connection open: what is read on is bounded. */
    @Test fun negative_whatIsReadAfterAFailedWriteIsBounded() {
        val pair = LoadedPair()
        withPair(pair) { c, s ->
            val records = Buffer()
            s.withSslForTest { ssl ->
                val plain = ByteArray(TlsConnection.MAX_PLAINTEXT_RECORD)
                val cipher = ByteArray(TlsConnection.FEED_CHUNK)
                repeat(4 * TlsConnection.READ_AFTER_WRITE_FAILURE / plain.size) {
                    check(Ksl.tcpWrite(ssl, plain, 0, plain.size) == plain.size)
                    while (true) {
                        val n = Ksl.tcpDrain(ssl, cipher, 0, cipher.size)
                        if (n <= 0) break
                        records.write(cipher, 0, n)
                    }
                }
            }
            pair.loaded = records
            pair.serverOut.writeFully(byteArrayOf(0)) // wakes the reader pump; the byte itself is never read
            assertTrue(withTimeout(10.seconds) { c.input.awaitContent(1) })
            pair.clientOut.cancel(broken)
            failWrite(c)
            var got = 0L
            val e =
                assertFails {
                    withTimeout(60.seconds) {
                        while (true) got += c.input.readExactly(1024).size
                    }
                }
            assertTrue(e.hasCause(broken), "after $got bytes: $e")
            // the bound, what the input held before (a ktor channel's 1 MiB and one write of the pump, both once more on the
            // reader's side of it), the plaintext the pump gathered and the pass that crossed the bound
            val most = TlsConnection.READ_AFTER_WRITE_FAILURE + (2 shl 20) + 4 * TlsConnection.READ_CHUNK
            assertTrue(got in TlsConnection.READ_AFTER_WRITE_FAILURE / 2..most, "$got bytes were read on")
        }
    }

    /**
     * The owner closes a connection whose input was failed and not read: the session goes. Whether the input still gives what
     * it held depends on what came first, its end or the close, as at any other end; it never reads as complete.
     */
    @Test fun aCloseAfterAFailedWriteReleasesTheSession() {
        val pair = ChannelPair()
        withPair(pair) { c, s ->
            s.output.writeFully(ByteArray(3 shl 19)) // the reader pump waits for room in the input
            s.output.flush()
            assertTrue(withTimeout(10.seconds) { c.input.awaitContent(1) })
            pair.clientOut.cancel(broken)
            failWrite(c)
            c.close()
            withTimeout(10.seconds) { while (!c.nativeFreedForTest) yield() }
            assertFails { withTimeout(10.seconds) { c.input.readExactly((3 shl 19) + 1) } }
            assertNotNull(c.input.closedCause)
        }
    }

    /** Nor does shutdown() wait for the application to read, or for a peer that owes nothing after a failed write. */
    @Test fun negative_aShutdownAfterAFailedWriteDoesNotWaitForTheApplication() {
        val pair = ChannelPair()
        withPair(pair) { c, s ->
            s.output.writeFully(ByteArray(3 shl 19)) // the reader pump waits for room in the input
            s.output.flush()
            assertTrue(withTimeout(10.seconds) { c.input.awaitContent(1) })
            pair.clientOut.cancel(broken)
            failWrite(c)
            runTest {
                // virtual time: it moves only if the shutdown waits on its bound
                c.shutdown(drainTimeout = null)
                assertEquals(0, currentTime)
            }
            withTimeout(10.seconds) { while (!c.nativeFreedForTest) yield() }
        }
    }
}
