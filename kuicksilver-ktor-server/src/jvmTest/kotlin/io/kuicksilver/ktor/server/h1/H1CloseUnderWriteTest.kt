// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.server.stopH1Writer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.Sink
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The engine closes an HTTP/1.1 connection's socket on a hard stop while its handler may still stream a response: the
 * pipeline's writer may then be inside a write of the socket's write channel, and the socket's close ends that channel
 * with ktor-io's close(), which (the server's channels have no autoFlush) moves the channel's write buffer to the socket's
 * writer unsynchronized against the write. The two change one kotlinx-io Buffer at once, and a pooled segment can be
 * recycled while the write still fills it (on the JVM and Android the pool is the process's). [stopH1Writer], which the
 * engine runs before the socket's close, stops the writer first. The output here holds the writer inside a write (the
 * access to its write buffer, where every ktor write starts) until the writer is cancelled, or until the close comes, so
 * the order is fixed, not raced.
 */
@OptIn(ExperimentalAtomicApi::class, InternalAPI::class)
class H1CloseUnderWriteTest {
    /** The socket's write channel; its next write stops inside, at its write buffer, until [release]. */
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

    /**
     * A hard stop under a streamed, close-delimited response: the socket's close comes only once the writer has stopped,
     * and the cut response ends with a failure (a reset on the socket), never with a clean end that would make it look whole
     * (RFC 9112 section 6.3 item 8).
     */
    @Test fun negative_theSocketClosesOnlyAfterTheResponseWriterStopped() =
        runBlocking {
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val toServer = ByteChannel()
            val out = HeldOutput()
            val read = AtomicLong(0)
            val closedUnderAWrite = AtomicBoolean(false)
            try {
                scope.launch {
                    val buf = ByteArray(8192)
                    runCatching {
                        while (true) {
                            val n = out.inner.readAvailable(buf)
                            if (n < 0) break
                            read.addAndFetch(n.toLong())
                        }
                    }
                }
                val connection = H1Connection(toServer, out, null, null)
                // not a child of the test's coroutine: nothing but [stopH1Writer] cancels the writer here
                scope.startH1Pipeline(connection, 45.seconds, 30.seconds) { request ->
                    request.release()
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                    output.flush()
                    val chunk = ByteArray(16 * 1024)
                    while (true) {
                        output.writeFully(chunk)
                        output.flush()
                    }
                }
                toServer.writeStringUtf8("GET /stream HTTP/1.1\r\nHost: s\r\n\r\n")
                toServer.flush()
                withTimeout(10.seconds) { while (read.load() == 0L) yield() }
                val writer = assertNotNull(connection.writer, "the pipeline did not hand its writer to the connection")
                // a cancelled writer may leave its write
                scope.launch {
                    while (!writer.isCancelled) yield()
                    out.release()
                }
                out.holdNextWrite()
                withTimeout(10.seconds) { while (!out.inWrite.load()) yield() }

                // the engine's close (TcpListener): the writer stopped, then the socket's close of its write channel
                stopH1Writer(connection, 5.seconds)
                if (out.inWrite.load() && !out.isClosedForWrite) closedUnderAWrite.store(true)
                out.release()
                runCatching { if (!out.inner.isClosedForWrite) out.inner.close() }

                assertFalse(closedUnderAWrite.load(), "the socket's write channel was closed while the response writer was inside a write")
                assertTrue(writer.isCompleted, "the writer was still running at the close")
                assertTrue(out.inner.closedCause != null, "the cut response ended cleanly, as if whole")
            } finally {
                out.release()
                scope.cancel()
            }
        }
}
