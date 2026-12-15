// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.fuzz

import io.ktor.utils.io.ClosedReadChannelException
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readByteArray
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The input of the `h1Response` fuzz target ([PiecedInput]): pieces handed over on demand, and an exact count of what was taken. */
@OptIn(InternalAPI::class)
class PiecedInputTest {
    private val wire = "0123456789".encodeToByteArray()

    private fun PiecedInput.buffered() = (readBuffer as Buffer).size

    /**
     * Bytes handed over but not read are not taken, however many pieces wait: the target's count once took bytes still in
     * its channel (flushed behind a read buffer that was not empty) for taken, and a Content-Length 0 body seemed to take
     * the next head.
     */
    @Test fun negative_bytesHandedOverButNotReadAreNotTaken() =
        runBlocking {
            val input = PiecedInput(wire, 3)
            assertEquals(0, input.taken)
            assertTrue(input.awaitContent(1))
            assertEquals(3L, input.buffered())
            assertEquals(0, input.taken)
            input.readBuffer.readByteArray(1)
            assertEquals(1, input.taken)
            // more than one piece wanted: pieces come until it is there, none counted as taken
            assertTrue(input.awaitContent(5))
            assertEquals(5L, input.buffered())
            assertEquals(1, input.taken)
            assertContentEquals("12345".encodeToByteArray(), input.readBuffer.readByteArray(5))
            assertEquals(6, input.taken)
        }

    /** A piece comes only when the reader waits for more: a buffered byte is enough for awaitContent(1). */
    @Test fun negative_noPieceBeforeTheReaderWaitsForIt() =
        runBlocking {
            val input = PiecedInput(wire, 4)
            assertTrue(input.awaitContent(1))
            assertTrue(input.awaitContent(1))
            assertTrue(input.awaitContent(4))
            assertEquals(4L, input.buffered())
        }

    /** The input ends after its last piece (shorter than the others), and at once for an empty one. */
    @Test fun endsAfterTheLastPiece() =
        runBlocking {
            val input = PiecedInput(wire, 4)
            assertTrue(input.awaitContent(10))
            assertFalse(input.isClosedForRead)
            assertFalse(input.awaitContent(11))
            assertContentEquals(wire, input.readByteArray(10))
            assertTrue(input.isClosedForRead)
            assertFalse(input.awaitContent(1))
            assertEquals(wire.size, input.taken)
            assertTrue(PiecedInput(ByteArray(0), 0).isClosedForRead)
        }

    /** Piece size 0: everything at once. */
    @Test fun pieceZeroHandsOverAll() =
        runBlocking {
            val input = PiecedInput(wire, 0)
            assertTrue(input.awaitContent(1))
            assertEquals(wire.size.toLong(), input.buffered())
            assertEquals(0, input.taken)
        }

    /** After a cancel every read fails with the cause under an I/O error, as a ktor channel's does. */
    @Test fun negative_readsAfterACancelFail() =
        runBlocking {
            val input = PiecedInput(wire, 2)
            val cause = IllegalStateException("gone")
            input.cancel(cause)
            input.cancel(IOException("second"))
            assertSame(cause, input.closedCause)
            assertTrue(input.isClosedForRead)
            assertSame(cause, assertFailsWith<ClosedReadChannelException> { input.awaitContent(1) }.cause)
            assertSame(cause, assertFailsWith<ClosedReadChannelException> { input.readBuffer }.cause)
            val plain = PiecedInput(wire, 2).apply { cancel(null) }
            assertTrue(plain.closedCause is IOException)
        }
}
