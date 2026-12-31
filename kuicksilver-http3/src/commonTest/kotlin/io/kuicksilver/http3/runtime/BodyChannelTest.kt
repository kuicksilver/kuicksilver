// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.cancel
import io.ktor.utils.io.peek
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.io.IOException
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** [BodyChannel] on its own: what it holds, how it ends, and that its two sides lose nothing between them. */
@OptIn(InternalAPI::class)
class BodyChannelTest {
    private val chunk = ByteArray(CHUNK) { it.toByte() }

    /** A pump that puts [bytes] and ends, waiting for room as the runtime's does. */
    private suspend fun BodyChannel.pump(bytes: ByteArray) {
        var at = 0
        while (at < bytes.size) {
            val n = minOf(CHUNK, bytes.size - at)
            put(bytes.copyOfRange(at, at + n), n)
            at += n
            while (!hasRoom()) roomSignal.receive()
        }
        finish()
    }

    @Test fun negative_aBodyNobodyReadsStopsItsPumpAtTheLimit() =
        h3Test {
            val body = BodyChannel()
            var put = 0L
            while (body.hasRoom()) {
                body.put(chunk, chunk.size)
                put += chunk.size
            }
            assertEquals(64L * 1024, put) // the documented limit, not the constant: see UnreadBodyTest
            // one byte read: what waited is the reader's now, and there is room again, for as much once more
            assertEquals(1, body.readAvailable(ByteArray(1), 0, 1))
            while (body.hasRoom()) {
                body.put(chunk, chunk.size)
                put += chunk.size
            }
            assertEquals(128L * 1024, put)
            // a reader with bytes of its own takes no more until it read them
            assertEquals(1000, body.readAvailable(ByteArray(1000), 0, 1000))
            assertFalse(body.hasRoom())
        }

    /** Room made after the pump found none and before it first asked for the signal still wakes it: the signal is made then. */
    @Test fun negative_roomMadeBeforeThePumpFirstWaitsWakesIt() =
        h3Test {
            val body = BodyChannel()
            while (body.hasRoom()) body.put(chunk, chunk.size)
            assertEquals(1, body.readAvailable(ByteArray(1), 0, 1))
            body.roomSignal.receive()
            assertTrue(body.hasRoom())
        }

    /** A read of more bytes at once than the body may hold is not a deadlock: the reader takes what waits as it waits. */
    @Test fun aReadLargerThanTheLimitIsServed() =
        h3Test {
            val body = BodyChannel()
            val size = 4 * BodyChannel.LIMIT.toInt()
            val bytes = Random(1).nextBytes(size)
            launch { body.pump(bytes) }
            assertContentEquals(bytes, body.peek(size)?.toByteArray())
            assertContentEquals(bytes, ByteArray(size).also { body.readFully(it) })
            assertFalse(body.awaitContent(1))
            assertTrue(body.isClosedForRead)
        }

    /** Reader and pump on different threads, reads of every size, readers cancelled while they wait: every byte, in order. */
    @Test fun negative_noByteIsLostOrDoubledBetweenTheTwoSides() =
        h3Test {
            repeat(20) { seed ->
                val random = Random(seed)
                val bytes = random.nextBytes(300_000)
                val body = BodyChannel()
                val pump = launch(Dispatchers.Default) { body.pump(bytes) }
                val got = ByteArray(bytes.size)
                var at = 0
                val buf = ByteArray(40_000)
                while (at < got.size) {
                    // a reader that gives up while it waits takes nothing with it
                    launch(
                        Dispatchers.Default,
                        CoroutineStart.UNDISPATCHED,
                    ) { body.awaitContent(1 + random.nextInt(100_000)) }.cancelAndJoin()
                    val n = body.readAvailable(buf, 0, 1 + random.nextInt(buf.size))
                    if (n < 0) break
                    buf.copyInto(got, at, 0, n)
                    at += n
                }
                assertEquals(got.size, at)
                assertContentEquals(bytes, got)
                assertEquals(-1, body.readAvailable(buf, 0, 1))
                pump.join()
            }
        }

    /** A cause drops what was not read and wakes both sides; the first cause stays. */
    @Test fun negative_aCancelledBodyFailsBothSides() =
        h3Test {
            val body = BodyChannel()
            while (body.hasRoom()) body.put(chunk, chunk.size)
            val pump =
                async(start = CoroutineStart.UNDISPATCHED) {
                    runCatching { while (!body.hasRoom()) body.roomSignal.receive() }.exceptionOrNull()
                }
            body.cancel(IOException("enough"))
            body.cancel(IOException("too late"))
            val e = pump.await()
            assertTrue(e is BodyAbandoned && e.reason?.message == "enough", "the pump ended with $e")
            assertEquals("enough", assertFailsWith<IOException> { body.awaitContent(1) }.message)
            assertEquals("enough", assertFailsWith<IOException> { body.readBuffer }.message)
            assertFailsWith<BodyAbandoned> { body.put(chunk, 1) }
        }

    /** A reader that waits is woken by a cancellation and by the end. */
    @Test fun negative_aWaitingReaderIsWokenByTheEndAndByACause() =
        h3Test {
            val ended = BodyChannel()
            val first = async(start = CoroutineStart.UNDISPATCHED) { ended.awaitContent(1) }
            ended.finish()
            assertFalse(first.await())
            val cancelled = BodyChannel()
            val second = async(start = CoroutineStart.UNDISPATCHED) { runCatching { cancelled.awaitContent(1) } }
            cancelled.cancel(IOException("enough"))
            assertEquals("enough", second.await().exceptionOrNull()?.message)
        }

    /** A complete body stays readable: a cancellation after its end changes nothing. */
    @Test fun aCompleteBodyOutlivesALateCancellation() =
        h3Test {
            val body = BodyChannel()
            body.put(chunk, 100)
            body.finish()
            assertFalse(body.isClosedForRead)
            body.cancel(IOException("late"))
            assertNull(body.closedCause)
            assertContentEquals(chunk.copyOf(100), body.readAllBytes())
            assertTrue(body.isClosedForRead)
        }

    /** A lost tunnel gives what it holds first, then the cause; the pump side knows of the cause at once. */
    @Test fun aLostTunnelIsReadBeforeItsCause() =
        h3Test {
            val body = BodyChannel()
            body.put(chunk, 100)
            body.lose(IOException("gone"))
            assertTrue(body.isClosedForWrite)
            assertEquals("gone", body.failure?.message)
            assertFailsWith<BodyAbandoned> { body.put(chunk, 1) }
            assertNull(body.closedCause)
            assertFalse(body.isClosedForRead)
            val got = ByteArray(200)
            assertEquals(100, body.readAvailable(got, 0, got.size))
            assertContentEquals(chunk.copyOf(100), got.copyOf(100))
            assertEquals("gone", body.closedCause?.message)
            assertEquals("gone", assertFailsWith<IOException> { body.awaitContent(1) }.message)
            assertEquals("gone", assertFailsWith<IOException> { body.readBuffer }.message)
        }

    /** More bytes than came, a reader that waits already, and a reader that wants no more: each ends with its cause. */
    @Test fun negative_aLostTunnelNeverReadsAsComplete() =
        h3Test {
            val short = BodyChannel()
            short.put(chunk, 100)
            short.lose(IOException("gone"))
            assertEquals("gone", assertFailsWith<IOException> { short.awaitContent(101) }.message)
            val empty = BodyChannel()
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { empty.awaitContent(1) } }
            empty.lose(IOException("gone"))
            assertEquals("gone", waiting.await().exceptionOrNull()?.message)
            val unwanted = BodyChannel()
            unwanted.put(chunk, 100)
            unwanted.lose(IOException("gone"))
            unwanted.cancel(IOException("enough"))
            assertEquals("enough", assertFailsWith<IOException> { unwanted.awaitContent(1) }.message)
            val cancelled = BodyChannel()
            cancelled.cancel(IOException("enough"))
            cancelled.lose(IOException("gone"))
            assertEquals("enough", cancelled.failure?.message)
        }

    /** Whatever the reader cancels with, the pump sees an abandoned body: not its own cancellation, nor a stream's failure. */
    @Test fun negative_theReadersReasonIsNotThePumpsOwnFailure() {
        for (reason in listOf(
            CancellationException("the call"),
            QuicException.StreamError.Reset(4, 1, io.kuicksilver.quic.Initiator.Peer),
            null,
        )) {
            val body = BodyChannel()
            body.cancel(reason)
            val e = assertFailsWith<BodyAbandoned> { body.hasRoom() }
            assertNull(H3Session.transportCause(e), "$reason")
            assertTrue(body.closedCause != null, "$reason: the body reads as complete")
        }
    }

    /**
     * The reader takes the last bytes and cancels between the pump's put and its look for room: the pump goes on to the
     * message's end, where a refusal would have it stop the stream. A reader that left content unread ends the pump there.
     */
    @Test fun negative_aPumpGoesOnBehindAReaderThatHadAllOfTheContent() =
        h3Test {
            for (all in listOf(true, false)) {
                val body = BodyChannel()
                val length = if (all) 2L else 3L
                var stops = 0
                val view = BodyReadChannel(body, isRead = { body.isReadWhole(length) }) { stops++ }
                body.put(chunk, 2)
                view.readFully(ByteArray(2))
                view.cancel(IOException("the call failed"))
                assertEquals(all, view.readWhole)
                assertEquals(if (all) 0 else 1, stops)
                if (all) {
                    assertTrue(body.hasRoom())
                    body.put(chunk, 0)
                } else {
                    assertFailsWith<BodyAbandoned> { body.hasRoom() }
                }
            }
        }
}
