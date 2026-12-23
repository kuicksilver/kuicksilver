// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.runtime.ClosingFrame
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.runtime.StreamRuntime
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** [ClosingFrame]: the last frame of the protocol above, in the packet of the CONNECTION_CLOSE (RFC 9114 section 5.3). */
@OptIn(InternalKuicksilverApi::class, ExperimentalAtomicApi::class)
class ClosingFrameTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val last = byteArrayOf(7, 1, 4)

    /** Sends [last] on [st] and keeps what it was asked and answered. */
    private inner class Frame(
        val st: QuicStream,
    ) : ClosingFrame {
        var asked = emptyList<Pair<Long, Long>>()
        var sent: Boolean? = null

        override fun onClosing(
            code: Long,
            firstUnseenBidi: Long,
            send: (QuicStream, ByteArray) -> Boolean,
        ) {
            asked = asked + (code to firstUnseenBidi)
            sent = send(st, last)
        }
    }

    private fun pair(block: suspend CoroutineScope.(ApiPair, QuicConnection, QuicConnection) -> Unit): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                ApiPair.open(serverQuic = quietQuic).use { p ->
                    val (c, s) = p.connect(quietQuic)
                    block(p, c, s)
                }
            }
        }

    /** A critical stream of [s] whose first bytes the client [c] has, and nothing on its way any more. */
    private suspend fun critical(
        p: ApiPair,
        c: QuicConnection,
        s: QuicConnection,
    ): Pair<QuicStream, QuicStream> {
        val out = s.openUni(StreamPriority.Critical)
        out.output.writeFully(byteArrayOf(0))
        val seen = c.acceptStream()
        assertContentEquals(byteArrayOf(0), seen.input.readByteArray(1))
        awaitSettled(p.server as EndpointLoop)
        awaitSettled(p.client as EndpointLoop)
        return out to seen
    }

    /** One datagram carries both; the reason, of the longest size we send, stays whole beside the frame. */
    @Test fun negative_theFrameGoesInThePacketOfTheClose() =
        pair { p, c, s ->
            val (out, seen) = critical(p, c, s)
            val frame = Frame(out)
            ClosingFrame.set(s, frame)
            val datagrams = AtomicInt(0)
            p.net.lose = { from, _, _ ->
                if (from == p.server.localAddress) datagrams.incrementAndFetch()
                false
            }
            s.close(256, "r".repeat(1024))
            assertContentEquals(last, seen.input.readByteArray(last.size))
            val end = assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.closed.await())
            assertEquals(256L, end.code)
            assertEquals("r".repeat(1024), end.reason)
            assertEquals(1, datagrams.load())
            assertEquals(listOf(256L to 0L), frame.asked)
            assertEquals(true, frame.sent)
        }

    /** The endpoint's close asks too, and names the first stream of the peer's it never saw. */
    @Test fun negative_theEndpointsCloseAsksEachConnection() =
        pair { p, c, s ->
            val (out, seen) = critical(p, c, s)
            val frame = Frame(out)
            ClosingFrame.set(s, frame)
            c.openBidi().output.writeFully(byteArrayOf(1))
            c.openBidi().output.writeFully(byteArrayOf(1))
            repeat(2) { s.acceptStream() }
            (p.server as EndpointLoop).closeWith(256, "bye")
            assertContentEquals(last, seen.input.readByteArray(last.size))
            assertEquals("bye", assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.closed.await()).reason)
            assertEquals(listOf(256L to 8L), frame.asked)
        }

    /** Asked once: a second close finds the connection closing, and one the peer closed is not this side's to end. */
    @Test fun aClosedConnectionIsNotAskedAgain() =
        pair { p, c, s ->
            val (out, _) = critical(p, c, s)
            val mine = Frame(out)
            ClosingFrame.set(s, mine)
            s.close(256, "")
            s.close(256, "")
            assertEquals(1, mine.asked.size)
            c.closed.await()
            val theirs = Frame(out)
            ClosingFrame.set(c, theirs)
            c.close(256, "")
            assertEquals(0, theirs.asked.size)
        }

    /** A write that was given up half way left a part of its frame on the stream: nothing goes into the middle of it. */
    @Test fun negative_theFrameNeverFollowsAPartOfAnother() =
        pair { p, c, s ->
            val (out, seen) = critical(p, c, s)
            val frame = Frame(out)
            ClosingFrame.set(s, frame)
            val writer = launch { out.output.writeFully(ByteArray(16 shl 20)) }
            seen.input.readByteArray(1) // it is on its way, and more than the credit
            writer.cancelAndJoin()
            // the reader takes what came, so there is credit again
            val read = launch { runCatching { while (true) seen.input.readByteArray(1000) } }
            assertTrue((out as StreamRuntime).awaitSendCredit() >= last.size)
            s.close(256, "bye")
            assertEquals(false, frame.sent)
            assertEquals("bye", assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.closed.await()).reason)
            read.join()
        }

    /** A stream of the other connection, a stream that ended and a failing frame: the close goes out as ever. */
    @Test fun negative_nothingAboutTheFrameHoldsTheCloseBack() =
        pair { p, c, s ->
            val (out, seen) = critical(p, c, s)
            out.output.flushAndClose()
            ClosingFrame.set(
                s,
                object : ClosingFrame {
                    override fun onClosing(
                        code: Long,
                        firstUnseenBidi: Long,
                        send: (QuicStream, ByteArray) -> Boolean,
                    ) {
                        assertEquals(false, send(out, last))
                        assertEquals(false, send(seen, last))
                        throw IllegalStateException("the frame failed")
                    }
                },
            )
            s.close(256, "bye")
            assertEquals("bye", assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.closed.await()).reason)
            assertFailsWith<Throwable> { seen.input.readByteArray(1) }
        }
}
