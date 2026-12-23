// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.server.engine.BaseApplicationResponse
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [DeclaredLengthOutput]: the invariant is that the inner channel never receives more than the declared length, and ends
 * cleanly only with exactly that many bytes; any other end is a failure of the inner channel.
 */
@OptIn(InternalAPI::class)
class DeclaredLengthOutputTest {
    private fun ByteChannel.buffered(): Long =
        runCatching { (this as io.ktor.utils.io.ByteReadChannel).readBuffer }.getOrNull()?.let { (it as kotlinx.io.Buffer).size } ?: 0

    @Test fun exactLengthInSeveralFlushesEndsCleanly() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 6)
            out.writeStringUtf8("abc")
            out.flush()
            out.writeStringUtf8("def")
            out.flushAndClose()
            assertNull(inner.closedCause)
            assertEquals("abcdef", inner.readBuffer().readString())
            out.flushAndClose() // twice: quiet
        }

    /** The flush that reaches the length ends the response; the application's own end, and more flushes, are quiet. */
    @Test fun theLastByteEndsTheInnerChannel() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 3)
            out.writeStringUtf8("ab")
            out.flush()
            assertFalse(inner.isClosedForWrite)
            out.writeStringUtf8("c")
            out.flush()
            assertTrue(inner.isClosedForWrite, "the response goes on after its last byte")
            assertNull(inner.closedCause)
            assertFalse(out.isClosedForWrite, "the application's channel is its own to end")
            out.flush()
            out.flushAndClose()
            assertTrue(out.isClosedForWrite)
            assertEquals("abc", inner.readBuffer().readString())
        }

    /** Bytes past the length once it went out fail the application's channel; the response stays whole. */
    @Test fun negative_moreAfterTheLastByteLeavesTheResponseWhole() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 3)
            out.writeStringUtf8("abc")
            out.flush()
            out.writeStringUtf8("d")
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooLong> { out.flush() }
            out.flushAndClose()
            out.cancel(IOException("a cleanup"))
            assertNull(inner.closedCause)
            assertEquals("abc", inner.readBuffer().readString())
        }

    @Test fun zeroLengthWithNoWriteEndsCleanly() =
        runTest {
            val inner = ByteChannel()
            DeclaredLengthOutput(inner, 0).flushAndClose()
            assertNull(inner.closedCause)
            assertEquals("", inner.readBuffer().readString())
        }

    @Test fun negative_zeroLengthTakesNoByte() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 0)
            out.writeBuffer.writeByte(1)
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooLong> { out.flush() }
            assertIs<BaseApplicationResponse.BodyLengthIsTooLong>(inner.closedCause)
        }

    @Test fun negative_anEndBeforeTheLengthFailsTheInnerChannel() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 10)
            out.writeStringUtf8("abc")
            out.flush()
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooSmall> { out.flushAndClose() }
            assertIs<BaseApplicationResponse.BodyLengthIsTooSmall>(inner.closedCause)
            assertTrue(out.isClosedForWrite)
            out.flushAndClose() // the end Ktor's `use` adds after the failure: quiet
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooSmall> { out.flush() }
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooSmall> { out.writeBuffer }
        }

    /** The unflushed tail counts: an end with bytes still in the buffer is judged by the total. */
    @Test fun negative_anEndWithUnflushedBytesShortOfTheLengthFails() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 10)
            out.writeBuffer.write(ByteArray(9))
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooSmall> { out.flushAndClose() }
            assertEquals(0, inner.buffered(), "nothing of a response that failed at its end is handed on")
        }

    @Test fun negative_aFlushPastTheLengthHandsNothingOn() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 4)
            out.writeFully(ByteArray(3))
            out.flush()
            out.writeFully(ByteArray(3)) // 6 > 4
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooLong> { out.flush() }
            assertIs<BaseApplicationResponse.BodyLengthIsTooLong>(inner.closedCause)
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooLong> { out.flush() } // again: the same failure
            out.flushAndClose()
        }

    /** One byte over, at the end: the end is a flush too. */
    @Test fun negative_anEndPastTheLengthFails() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 2)
            out.writeBuffer.write(ByteArray(3))
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooLong> { out.flushAndClose() }
            assertIs<BaseApplicationResponse.BodyLengthIsTooLong>(inner.closedCause)
        }

    /** A cancellation keeps its cause on the inner channel (never a clean end), and the end after it is quiet. */
    @Test fun cancelFailsTheInnerChannelAndTheEndAfterItIsQuiet() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 10)
            out.writeStringUtf8("abc")
            out.cancel(CancellationException("the call was cancelled"))
            assertTrue(inner.closedCause != null, "a cancelled response is not ended cleanly")
            out.flushAndClose()
            out.cancel(IOException("again"))
        }

    /** The inner channel failed by someone else (the connection's writer): an end is quiet, a flush fails with its cause. */
    @Test fun aFailedInnerChannelFailsTheFlushAndQuietsTheEnd() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, 10)
            inner.cancel(IOException("the client went away"))
            out.writeBuffer.write(ByteArray(2))
            assertFailsWith<IOException> { out.flush() }
            out.flushAndClose()
        }

    @Test fun negative_aNegativeLengthIsRefused() {
        assertFailsWith<IllegalArgumentException> { DeclaredLengthOutput(ByteChannel(), -1) }
    }

    /** Long.MAX_VALUE as the length does not overflow the count. */
    @Test fun theLargestLengthDoesNotOverflow() =
        runTest {
            val inner = ByteChannel()
            val out = DeclaredLengthOutput(inner, Long.MAX_VALUE)
            out.writeStringUtf8("abc")
            out.flush()
            assertFailsWith<BaseApplicationResponse.BodyLengthIsTooSmall> { out.flushAndClose() }
        }
}
