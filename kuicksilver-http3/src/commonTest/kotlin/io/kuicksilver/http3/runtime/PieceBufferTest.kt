// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.testkit.WakesWithNothing
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.io.IOException
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The buffer a body's sender and pump take when content comes ([pieceBuffer], [fitting]). */
class PieceBufferTest {
    /** The pieces a body sender reads from a channel written with [writes] (positive: bytes, 0: a flush). */
    private suspend fun kotlinx.coroutines.CoroutineScope.pieces(
        writes: List<Int>,
        sized: Boolean,
    ): Pair<List<Int>, Int> {
        val channel = ByteChannel()
        var allocated = 0
        val reader =
            async(start = CoroutineStart.UNDISPATCHED) {
                val out = ArrayList<Int>()
                var buf = if (sized) NO_BYTES else ByteArray(CHUNK)
                while (true) {
                    if (sized) buf = channel.pieceBuffer(buf).also { if (it !== buf) allocated += it.size }
                    val n = channel.readAvailable(buf, 0, buf.size)
                    if (n < 0) break
                    out += n
                    kotlinx.coroutines.yield()
                }
                out
            }
        for (n in writes) {
            if (n > 0) channel.writeBuffer.write(ByteArray(n)) else channel.flush()
            if (n == 0) kotlinx.coroutines.yield()
        }
        channel.flushAndClose()
        return reader.await() to allocated
    }

    /** RFC 9114 section 7.2.1: one DATA frame a piece, so the pieces must be those a buffer of the full size gave. */
    @Test fun thePiecesAreThoseOfAFullBuffer() =
        virtualTest {
            for (seed in 1..200) {
                val random = Random(seed)
                val writes =
                    List(random.nextInt(1, 30)) {
                        if (random.nextInt(3) == 0) 0 else random.nextInt(1, 1 shl random.nextInt(1, 17))
                    }
                assertEquals(pieces(writes, sized = false).first, pieces(writes, sized = true).first, "seed $seed: $writes")
            }
        }

    @Test fun aSmallBodyTakesWhatItNeeds() = virtualTest { assertEquals(listOf(5) to 5, pieces(listOf(5), sized = true)) }

    @Test fun growingPiecesTakeAFewBuffers() =
        virtualTest {
            val (pieces, allocated) = pieces((1..2000).flatMap { listOf(it, 0) }, sized = true)
            assertEquals(2_001_000, pieces.sum())
            assertTrue(allocated < 2 * CHUNK, "$allocated bytes of buffers for pieces up to ${pieces.max()}")
        }

    /** A wait that brought nothing is no end, and its piece is as large as what comes then (it was one byte). */
    @Test fun aWaitThatBringsNothingGoesOn() =
        virtualTest {
            val source = WakesWithNothing(listOf(null, ByteArray(3), null, null, ByteArray(6_000), null))
            var buf = NO_BYTES
            val pieces = ArrayList<Int>()
            while (true) {
                buf = source.pieceBuffer(buf)
                val n = source.readAvailable(buf, 0, buf.size)
                if (n < 0) break
                pieces += n
            }
            assertEquals(listOf(3, 6_000), pieces)
        }

    /** A channel whose waits all come back at once leaves the thread to the one that gives its content. */
    @Test fun aWaitForNothingLeavesItsThread() =
        virtualTest {
            val content = ByteChannel()
            var waits = 0
            val source =
                object : ByteReadChannel by content {
                    override suspend fun awaitContent(min: Int): Boolean {
                        check(++waits < 1_000) { "the reader kept the thread" }
                        return true
                    }
                }
            val buffer = async(start = CoroutineStart.UNDISPATCHED) { source.pieceBuffer(NO_BYTES) }
            content.writeBuffer.write(ByteArray(5))
            content.flush()
            assertEquals(5, buffer.await().size)
        }

    @Test fun aBufferThatFitsIsKept() {
        val held = ByteArray(100)
        assertSame(held, held.fitting(0))
        assertSame(held, held.fitting(100))
        assertEquals(200, held.fitting(101).size)
        assertEquals(CHUNK, ByteArray(CHUNK - 1).fitting(CHUNK).size)
        assertSame(NO_BYTES, NO_BYTES.fitting(0))
    }

    /** The end and the failure of a channel are the read's to tell. */
    @Test fun theEndTakesNoBuffer() =
        virtualTest {
            assertSame(NO_BYTES, ByteReadChannel.Empty.pieceBuffer(NO_BYTES))
            assertEquals(-1, ByteReadChannel.Empty.readAvailable(NO_BYTES, 0, 0))
            val failed = ByteChannel()
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { failed.pieceBuffer(NO_BYTES) } }
            failed.cancel(IOException("gone"))
            assertFailsWith<IOException> { waiting.await().getOrThrow() }
        }
}
