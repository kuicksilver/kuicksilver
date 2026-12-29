// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What a reader is told when the bytes of one stream turn up in another, move, get lost or come twice. */
class SourcedBytesTest {
    private val mine = SourcedBytes(connection = 1, stream = 2)
    private val other = SourcedBytes(connection = 3, stream = 4)

    /** The bytes of [mine] in chunks of [CHUNK]. */
    private fun chunks(n: Int = 8) = MutableList(n) { mine.bytes(it * CHUNK.toLong(), CHUNK) }

    private fun joined(chunks: List<ByteArray>): ByteArray = chunks.fold(ByteArray(0)) { a, b -> a + b }

    /** Reads [bytes] in pieces of every size, and has the check end the stream as a whole one. */
    private fun read(
        bytes: ByteArray,
        size: Long = bytes.size.toLong(),
        check: SourcedCheck = mine.check(),
    ) {
        val r = Random(7)
        var at = 0
        while (at < bytes.size) {
            val n = minOf(r.nextInt(1, 700), bytes.size - at)
            check.accept(bytes, at, at + n)
            at += n
        }
        check.whole(size)
    }

    private fun verdict(
        bytes: ByteArray,
        size: Long = bytes.size.toLong(),
    ): String = assertFailsWith<CorruptDataError> { read(bytes, size) }.message!!

    private fun assertSays(
        what: String,
        message: String,
    ) = assertTrue(what in message, "expected \"$what\" in: $message")

    @Test fun theBytesOfAStreamPassHoweverTheyAreCut() {
        read(joined(chunks()))
        assertContentEquals(joined(chunks()), mine.bytes(0, 8 * CHUNK))
        assertContentEquals(mine.bytes(1000, 77), mine.bytes(0, 2000).copyOfRange(1000, 1077))
        val cut = mine.check()
        cut.accept(mine.bytes(0, 1234))
        assertEquals(1234, cut.prefix())
    }

    @Test fun negative_twoBuffersSwappedNameTheOneThatCame() {
        val swapped = chunks().also { c -> c[2] = c[5].also { c[5] = c[2] } }
        assertSays(
            "connection 1 stream 2 offset ${2 * CHUNK}: 64 or more bytes of its own from offset ${5 * CHUNK}, ",
            verdict(joined(swapped)),
        )
    }

    @Test fun negative_aBufferOfAnotherStreamNamesItAndTheOffset() {
        val c = chunks().also { it[3] = other.bytes(777, CHUNK) }
        assertSays("offset ${3 * CHUNK}: 64 or more bytes of connection 3 stream 4 from offset 777.", verdict(joined(c)))
    }

    /** The first bytes of the other stream, after some that are nobody's. */
    @Test fun negative_aStreamThatBeginsInTheMiddleIsNamedFromItsFirstByte() {
        val c = chunks().also { it[1] = ByteArray(9) { 1 } + other.bytes(0, CHUNK - 9) }
        assertSays(
            "9 bytes that hold no whole cell of anyone, then 55 or more bytes of connection 3 stream 4 from offset 0.",
            verdict(joined(c)),
        )
    }

    @Test fun negative_dataShiftedByOneByteIsCaughtEitherWay() {
        val all = joined(chunks())
        assertSays(
            "offset 1000: 64 or more bytes of its own from offset 1001, 1 ahead",
            verdict(all.copyOf(1000) + all.copyOfRange(1001, all.size)),
        )
        // the doubled byte equals none of the next ones here
        assertSays("of its own from offset 1000, 1 back", verdict(all.copyOf(1001) + all.copyOfRange(1000, all.size)))
    }

    @Test fun negative_aChunkDoubledOrDroppedIsCaught() {
        val doubled = chunks().also { it.add(3, it[2]) }
        assertSays("offset ${3 * CHUNK}: 64 or more bytes of its own from offset ${2 * CHUNK}, $CHUNK back", verdict(joined(doubled)))
        val dropped = chunks().also { it.removeAt(3) }
        assertSays("offset ${3 * CHUNK}: 64 or more bytes of its own from offset ${4 * CHUNK}, $CHUNK ahead", verdict(joined(dropped)))
    }

    /** What is lost at the end leaves nothing wrong to see: only the length tells. */
    @Test fun negative_aLostEndIsCaughtByTheLength() {
        assertSays("it ended after $CHUNK bytes, and ${2 * CHUNK} were written", verdict(joined(chunks(1)), 2L * CHUNK))
    }

    /** Too few bytes for a whole cell: the stream's own from near by are still told, others are not made up. */
    @Test fun negative_aFewWrongBytesAtTheEndAreCaught() {
        val all = joined(chunks())
        assertSays("its last 10 bytes are its own from offset 1001, 1 ahead", verdict(all.copyOf(1000) + all.copyOfRange(1001, 1011)))
        assertSays("10 bytes at its end, too few to say whose", verdict(all.copyOf(1000) + other.bytes(5, 10)))
        assertSays("1 bytes at its end", verdict(all.copyOf(1000) + (all[1000] + 1).toByte()))
    }

    @Test fun negative_bytesOfNobodyAreSaidToBe() {
        assertSays("64 or more bytes that are nobody's", verdict(joined(chunks().also { it[4] = ByteArray(CHUNK) })))
        val one = joined(chunks()).also { it[1000] = (it[1000] + 1).toByte() }
        assertSays("offset 1000: 8 bytes that hold no whole cell of anyone, then it goes on as it should", verdict(one))
    }

    /** Streams have no order among themselves: the first bytes say which one was handed over. */
    @Test fun streamsHandedOverInAnotherOrderPass() {
        val streams = List(6) { SourcedBytes(9, it.toLong()) }
        val order = streams.shuffled(Random(3)).map { it.bytes(0, CHUNK) }
        val came =
            order.map { bytes ->
                val s = sourceOf(bytes)!!
                assertEquals(9 to 0L, s.connection to s.offset)
                read(bytes, check = SourcedBytes(9, s.stream).check())
                s.stream
            }
        assertEquals(streams.map { it.stream }, came.sorted())
    }

    /** Every alignment of [SourcedBytes.ENOUGH] bytes is read, the largest numbers too, and nothing is read out of noise. */
    @Test fun anyRunOfEnoughBytesIsRead() {
        for (s in listOf(mine, SourcedBytes(0, 0), SourcedBytes((1 shl 24) - 1, (1L shl 40) - 1))) {
            for (offset in 100L..132L) {
                assertEquals(ByteSource(s.connection, s.stream, offset), sourceOf(s.bytes(offset, SourcedBytes.ENOUGH)))
            }
        }
        assertNull(sourceOf(Random(1).nextBytes(4096)))
        assertNull(sourceOf(ByteArray(4096)))
        assertNull(sourceOf(ByteArray(3)))
    }

    private companion object {
        const val CHUNK = 1000
    }
}
