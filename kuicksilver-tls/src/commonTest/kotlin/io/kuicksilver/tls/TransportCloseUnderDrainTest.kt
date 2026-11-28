// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.Sink
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.seconds

/**
 * The owner of a TLS session's transport ends its write side with [TlsConnection.closeTransportOutput], under the session's
 * drain lock. A socket's close ends it so after close_notify (a server's FIN at once, `TlsSocket.close`), after the session's
 * close and after a failure alert, and none of those waits for the drainer pump, which may still be inside a drain into the
 * transport: ktor-io's flushAndClose moves the channel's write buffer unsynchronized against such a write, the two then
 * change one kotlinx-io Buffer at once, and a pooled segment can be recycled while the drain still fills it (on the JVM and
 * Android the pool is the process's). Before, the owners called `flushAndClose` on the transport directly. Common: it runs
 * on the JVM and on Native (the pumps run on Dispatchers.Default there too). The transport
 * here holds a drain inside its write (the access to its write buffer, where every ktor write starts) until the test lets it
 * go, so the order is fixed, not raced.
 */
@OptIn(ExperimentalAtomicApi::class, InternalAPI::class)
class TransportCloseUnderDrainTest {
    private val caches = TestCaches()

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
    }

    @AfterTest fun closeCaches() = caches.close()

    /** The server's transport output: its next write stops inside, at its write buffer, until [release]. */
    private class HeldOutput(
        private val inner: ByteChannel,
    ) : ByteWriteChannel {
        private val hold = AtomicBoolean(false)
        private val released = AtomicBoolean(false)

        /** A write is held inside right now. */
        val inWrite = AtomicBoolean(false)

        /** flushAndClose came while a write was held inside. */
        val closedUnderAWrite = AtomicBoolean(false)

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
                    while (!released.load() && giveUp.hasNotPassedNow()) {
                        // spins on the pump's thread: the drain is held inside its write, without suspending
                    }
                    inWrite.store(false)
                }
                return inner.writeBuffer
            }

        override suspend fun flush() = inner.flush()

        override suspend fun flushAndClose() {
            if (inWrite.load()) closedUnderAWrite.store(true)
            inner.flushAndClose()
        }

        override fun cancel(cause: Throwable?) = inner.cancel(cause)
    }

    private class HeldPair : ChannelPair() {
        private val c2s = ByteChannel(autoFlush = true)
        private val s2c = ByteChannel(autoFlush = true)
        val held = HeldOutput(s2c)
        override val clientIn: ByteReadChannel get() = s2c
        override val clientOut: ByteWriteChannel get() = c2s
        override val serverIn: ByteReadChannel get() = c2s
        override val serverOut: ByteWriteChannel get() = held
    }

    /** The transport's end comes after the drain that was inside its write, and what that drain carried still arrives. */
    @Test fun negative_theTransportOutputEndsOnlyBetweenDrains(): Unit =
        runBlocking {
            val pair = HeldPair()
            val (cd, sd) = connect(TcpFixtures.client(), TcpFixtures.server(), pair, caches.new())
            val client = withTimeout(20.seconds) { cd.await() }
            val server = withTimeout(20.seconds) { sd.await() }
            try {
                val payload = ByteArray(4000) { it.toByte() }
                pair.held.holdNextWrite()
                server.output.writeFully(payload)
                server.output.flush()
                withTimeout(10.seconds) { while (!pair.held.inWrite.load()) yield() } // the writer pump's drain is inside
                // the owner's end of the transport, as TlsSocket.close's: started at once, so a close that does not wait for
                // the drain reaches the transport before the release below
                val closing = async(start = CoroutineStart.UNDISPATCHED) { server.closeTransportOutput() }
                val underTheDrain = pair.held.closedUnderAWrite.load()
                pair.held.release()
                withTimeout(10.seconds) { closing.await() }
                assertFalse(
                    underTheDrain || pair.held.closedUnderAWrite.load(),
                    "the transport was closed while a drain was inside its write",
                )
                assertContentEquals(payload, withTimeout(10.seconds) { client.input.readExactly(payload.size) }, "the drained records")
            } finally {
                pair.held.release()
                server.close()
                client.close()
            }
        }
}
