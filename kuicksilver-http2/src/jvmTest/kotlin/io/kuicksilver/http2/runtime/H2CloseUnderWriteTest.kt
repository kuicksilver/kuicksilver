// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.discard
import io.kuicksilver.http2.Http2Settings
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlinx.io.Sink
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The transport of an HTTP/2 connection is closed only once its frame writer has stopped writing the connection's output.
 * The close of a socket ends the socket's write channel, and ktor-io's close of a channel without autoFlush (the server
 * engine's) first moves the channel's write buffer to the socket's writer, unsynchronized against a write running at that
 * moment: the two then change one kotlinx-io Buffer at once, and a pooled segment can be recycled while the write still
 * fills it (on the JVM and Android the pool is the process's). Before, a lost transport ([H2Runtime.lost], the engine's
 * abort, the hard close past the in-order bound) called closeTransport at once, from the coroutine that found the loss,
 * while the writer might be inside a write. The output here holds the writer inside its write (the access to its write
 * buffer, where every ktor write starts) until the test lets it go, so the order is fixed, not raced.
 */
@OptIn(ExperimentalAtomicApi::class, InternalAPI::class)
class H2CloseUnderWriteTest {
    /** A connection's output whose next write stops inside, at its write buffer, until [release]. */
    private class HeldOutput : ByteWriteChannel {
        val inner = ByteChannel()
        private val hold = AtomicBoolean(false)
        private val released = AtomicBoolean(false)

        /** A write is held inside right now. */
        val inWrite = AtomicBoolean(false)

        fun holdNextWrite() = hold.store(true)

        fun release() = released.store(true)

        override val isClosedForWrite: Boolean get() = inner.isClosedForWrite
        override val closedCause: Throwable? get() = inner.closedCause
        override val writeBuffer: Sink
            get() {
                if (hold.compareAndSet(expectedValue = true, newValue = false)) {
                    inWrite.store(true)
                    val giveUp =
                        kotlin.time.TimeSource.Monotonic
                            .markNow() + 30.seconds
                    while (!released.load() && giveUp.hasNotPassedNow()) Thread.onSpinWait()
                    inWrite.store(false)
                }
                return inner.writeBuffer
            }

        override suspend fun flush() = inner.flush()

        override suspend fun flushAndClose() = inner.flushAndClose()

        override fun cancel(cause: Throwable?) = inner.cancel(cause)
    }

    private class Outcome(
        /** closeTransport ran while a write was held inside the output. */
        val closedUnderAWrite: Boolean,
        /** closeTransport ran at all. */
        val closed: Boolean,
        /** How many times closeTransport ran. */
        val closes: Int,
    )

    /**
     * Runs a server connection whose first write (its SETTINGS) is held, ends the connection with [end] while it is, then lets
     * the write go and waits for the transport's close.
     */
    private fun closeUnderAHeldWrite(end: (H2ServerConnection) -> Unit): Outcome =
        runBlocking {
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val toServer = ByteChannel()
            val out = HeldOutput()
            out.holdNextWrite()
            val closedUnderAWrite = AtomicBoolean(false)
            val closes = AtomicInt(0)
            val closed = CompletableDeferred<Unit>()
            try {
                scope.launch { runCatching { out.inner.discard() } }
                val c =
                    H2ServerConnection.start(toServer, out, Http2Settings.Default, scope, closeTransport = {
                        // as a socket's close: the write channel ends (ktor-io's close, which moves the write buffer)
                        if (out.inWrite.load() && !out.isClosedForWrite) closedUnderAWrite.store(true)
                        closes.addAndFetch(1)
                        runCatching { out.inner.close() }
                        toServer.cancel(null)
                        closed.complete(Unit)
                    })
                withTimeout(10.seconds) { while (!out.inWrite.load()) yield() }
                end(c)
                val underTheWrite = closedUnderAWrite.load() // before the release: a close that came now came under the write
                out.release()
                val done = withTimeoutOrNull(10.seconds) { closed.await() } != null
                Outcome(underTheWrite || closedUnderAWrite.load(), done, closes.load())
            } finally {
                out.release()
                scope.cancel()
            }
        }

    /** The engine's abort (a send-stall or idle bound, a failed TLS session) while the writer writes the SETTINGS. */
    @Test fun negative_anAbortClosesTheTransportOnlyAfterTheWriterStopped() {
        val outcome = closeUnderAHeldWrite { it.abort(IOException("the engine aborted the connection")) }
        assertFalse(outcome.closedUnderAWrite, "the transport was closed while the frame writer was inside a write")
        assertTrue(outcome.closed, "the transport was never closed")
        assertEquals(1, outcome.closes, "the transport is closed once")
    }

    /** The input lost (a reset read by the reader) while the writer writes: the reader's loss does not close under it. */
    @Test fun negative_aLostInputClosesTheTransportOnlyAfterTheWriterStopped() {
        val outcome =
            closeUnderAHeldWrite { c ->
                c.rt.lost(IOException("connection reset by peer"))
            }
        assertFalse(outcome.closedUnderAWrite, "the transport was closed while the frame writer was inside a write")
        assertTrue(outcome.closed, "the transport was never closed")
        assertEquals(1, outcome.closes, "the transport is closed once")
    }

    /**
     * A writer that does not stop within the bound (a write that never returns) does not hold the transport: past it the
     * output is ended without the move (`cancel(null)`, which touches neither buffer) and the transport is closed.
     */
    @Test fun negative_aWriterThatDoesNotStopIsCutOffWithoutTheMove() =
        runBlocking {
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val toServer = ByteChannel()
            val out = HeldOutput()
            out.holdNextWrite()
            val closedUnderAnOpenWrite = AtomicBoolean(false)
            val closed = CompletableDeferred<Unit>()
            try {
                scope.launch { runCatching { out.inner.discard() } }
                val c =
                    H2ServerConnection.start(toServer, out, Http2Settings.Default, scope, closeTransport = {
                        // still inside the write: only an output already ended without the move may be closed now
                        if (out.inWrite.load() && !out.isClosedForWrite) closedUnderAnOpenWrite.store(true)
                        closed.complete(Unit)
                    })
                withTimeout(10.seconds) { while (!out.inWrite.load()) yield() }
                c.abort(IOException("the engine aborted the connection"))
                val done = withTimeoutOrNull(10.seconds) { closed.await() } != null // the write is still held
                assertTrue(done, "a writer stuck inside a write held the transport open")
                assertTrue(out.inWrite.load(), "the test let the write go too early")
                assertFalse(closedUnderAnOpenWrite.load(), "the transport was closed under the write without ending the output first")
                assertTrue(out.isClosedForWrite, "the output was not ended")
                assertEquals(null, out.closedCause, "the output was ended with a failure, not cleanly")
            } finally {
                out.release()
                scope.cancel()
            }
        }
}
