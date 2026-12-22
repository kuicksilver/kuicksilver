// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

class ContentQueueTest {
    private fun ContentQueue.assertBounded(what: String = "") {
        assertTrue(arrayCount <= 2 * (size / ContentQueue.SEGMENT + 1), "$what: $arrayCount arrays for $size bytes")
    }

    /** The arrays behind the content follow its size, not the number of DATA frames it came in. */
    @Test
    fun negative_smallPiecesDoNotEachHoldAnArray() {
        for (piece in listOf(1, 2, 7, 100, 1_000, 2_049)) {
            val q = ContentQueue()
            var sent = 0
            while (sent < 1_000_000) {
                q.add(ByteArray(piece) { (sent + it).toByte() })
                sent += piece
                if (sent < 100 * piece) q.assertBounded("pieces of $piece")
            }
            assertEquals(sent.toLong(), q.size)
            q.assertBounded("pieces of $piece")
            assertTrue(q.capacity <= 2 * q.size, "pieces of $piece: ${q.capacity} bytes of arrays for ${q.size}")
            assertContentEquals(ByteArray(sent) { it.toByte() }, q.take(Long.MAX_VALUE).bytes())
        }
    }

    /** A frame of the usual size is kept as it came. */
    @Test
    fun aLargePieceIsNotCopied() {
        val q = ContentQueue()
        val a = ByteArray(16_384)
        val b = ByteArray(16_384)
        q.add(a)
        q.add(b)
        val out = q.take(Long.MAX_VALUE)
        assertEquals(2, out.size)
        assertSame(a, out[0].bytes)
        assertSame(b, out[1].bytes)
        assertTrue(q.isEmpty())
    }

    /**
     * Pieces of any size added and taken in any order: the content comes out as it went in, and a piece taken out keeps its
     * bytes whatever is added after it (its reader copies them outside the owner's lock).
     */
    @Test
    fun randomAddsAndTakesKeepTheContent() {
        for (seed in 0 until 200) {
            val r = Random(seed)
            val q = ContentQueue()
            var added = 0
            var taken = 0
            val out = ArrayList<ContentPiece>()
            repeat(300) {
                when (r.nextInt(8)) {
                    in 0..4 -> {
                        val n = if (r.nextInt(6) == 0) r.nextInt(20_000) else r.nextInt(40)
                        val from = added
                        q.add(ByteArray(n) { pattern(from + it) })
                        added += n
                    }

                    else -> {
                        val max = if (r.nextBoolean()) r.nextLong(1, 50) else r.nextLong(1, 40_000)
                        val got = q.take(max)
                        val n = got.sumOf { it.to - it.from }
                        assertEquals(minOf(max, (added - taken).toLong()), n.toLong(), "seed $seed")
                        taken += n
                        out += got
                    }
                }
                assertEquals((added - taken).toLong(), q.size, "seed $seed")
                assertEquals(q.size == 0L, q.isEmpty(), "seed $seed")
                q.assertBounded("seed $seed")
            }
            out += q.take(Long.MAX_VALUE)
            assertContentEquals(ByteArray(added) { pattern(it) }, out.bytes(), "seed $seed") // read only now, after every add
        }
    }

    @Test
    fun clearDropsWhatIsLeftAndTheQueueGoesOn() {
        val q = ContentQueue()
        repeat(10) { q.add(byteArrayOf(1)) }
        q.take(3)
        assertEquals(7, q.clear())
        assertEquals(0, q.clear())
        assertTrue(q.isEmpty())
        assertEquals(0, q.arrayCount)
        assertEquals(emptyList(), q.take(5))
        q.add(ByteArray(0))
        assertEquals(0, q.arrayCount)
        q.add(byteArrayOf(4))
        q.add(byteArrayOf(5))
        assertEquals(emptyList(), q.take(0))
        assertContentEquals(byteArrayOf(4, 5), q.take(9).bytes())
    }

    private fun pattern(i: Int): Byte = (i * 31 + i / 251).toByte()

    private fun List<ContentPiece>.bytes(): ByteArray {
        val all = ByteArray(sumOf { it.to - it.from })
        var at = 0
        for (p in this) {
            p.bytes.copyInto(all, at, p.from, p.to)
            at += p.to - p.from
        }
        return all
    }
}
