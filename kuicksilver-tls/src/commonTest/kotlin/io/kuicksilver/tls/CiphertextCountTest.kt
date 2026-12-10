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
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * [TlsConnection.ciphertextSent] is never behind the transport: at the moment the transport takes bytes (its flush, after
 * which a socket's writer hands them to the kernel on another thread), the count already has them. The Ktor client's
 * HTTP/1.1 WebSocket waits for its Close to reach the kernel by the growth of the socket's count against this one's from
 * the hand-over on (`H1Connection.outputTakenFromNow`). The count used to grow after the flush: a hand-over that read the
 * two in between (the upgrade request's record taken by the kernel and answered by the server, the session not yet at its
 * count) saw the socket's count ahead by that record, and from then on its growth stayed that record short of the
 * ciphertext's for good: the wait ended only with the session's close wait, and `close()` of the session with it (the
 * API 24 emulator: ClientWebSocketCloseOrderTest.negative_engineCloseCutsAHeldEndSlowerThanTheGraceAtItsBound timed out
 * after 60 s, the close wait of that test). The transport here compares the two counts inside its flush, so the order is
 * fixed, not raced.
 */
@OptIn(ExperimentalAtomicApi::class, InternalAPI::class)
class CiphertextCountTest {
    private val caches = TestCaches()

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
    }

    @AfterTest fun closeCaches() = caches.close()

    /** The client's transport output: counts what it takes at each flush, as a socket's writer counts what the kernel took. */
    private class CountingOutput(
        private val inner: ByteChannel,
    ) : ByteWriteChannel {
        /** The bytes flushed through so far, the handshake's included. */
        val taken = AtomicLong(0)

        /** The session whose count is compared, once the handshake made it. */
        val session = AtomicReference<TlsConnection?>(null)

        /** The most the transport was ahead of the session's count at a flush; the flushes compared. */
        val mostAhead = AtomicLong(Long.MIN_VALUE)
        val compared = AtomicLong(0)

        override val isClosedForWrite: Boolean get() = inner.isClosedForWrite
        override val closedCause: Throwable? get() = inner.closedCause
        override val writeBuffer: Sink get() = inner.writeBuffer

        override suspend fun flush() {
            count()
            inner.flush()
        }

        override suspend fun flushAndClose() {
            count()
            inner.flushAndClose()
        }

        private fun count() {
            // a closed channel has no write buffer: its flush fails as it would have
            val n = runCatching { (inner.writeBuffer as Buffer).size }.getOrNull() ?: return
            val now = taken.addAndFetch(n)
            val s = session.load() ?: return
            if (n == 0L) return
            compared.addAndFetch(1)
            val ahead = now - s.ciphertextSent
            while (true) {
                val most = mostAhead.load()
                if (ahead <= most || mostAhead.compareAndSet(most, ahead)) break
            }
        }

        override fun cancel(cause: Throwable?) = inner.cancel(cause)
    }

    private class CountingPair : ChannelPair() {
        private val c2s = ByteChannel(autoFlush = true)
        private val s2c = ByteChannel(autoFlush = true)
        val counting = CountingOutput(c2s)
        override val clientIn: ByteReadChannel get() = s2c
        override val clientOut: ByteWriteChannel get() = counting
        override val serverIn: ByteReadChannel get() = c2s
        override val serverOut: ByteWriteChannel get() = s2c
    }

    /** At every flush of application records the count has what the transport takes, and at the end it is the same total. */
    @Test fun negative_theCiphertextCountIsNeverBehindTheTransport(): Unit =
        runBlocking {
            val pair = CountingPair()
            val (cd, sd) = connect(TcpFixtures.client(), TcpFixtures.server(), pair, caches.new())
            val client = withTimeout(20.seconds) { cd.await() }
            val server = withTimeout(20.seconds) { sd.await() }
            try {
                pair.counting.session.store(client)
                val payload = ByteArray(40_000) { it.toByte() } // several records, several drains
                repeat(3) {
                    client.output.writeFully(payload)
                    client.output.flush()
                    assertContentEquals(payload, withTimeout(10.seconds) { server.input.readExactly(payload.size) })
                }
                assertTrue(pair.counting.compared.load() > 0, "no flush of the transport was compared")
                val ahead = pair.counting.mostAhead.load()
                assertTrue(ahead <= 0, "the transport took $ahead bytes the session's ciphertext count did not have yet")
                // everything the session wrote went through its count: the handshake's flights and the records above. The
                // server read the last of them, so the client's drain has written them; its count came before that
                assertEquals(pair.counting.taken.load(), client.ciphertextSent, "the count against what the transport took")
            } finally {
                server.close()
                client.close()
            }
        }
}
